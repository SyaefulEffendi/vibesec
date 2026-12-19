import crypto from 'node:crypto';
import net from 'node:net';
import { isGeminiConfigured } from '../config/gemini.js';
import { prisma } from '../config/prisma.js';
import { enrichFindingsWithRemediation } from '../services/geminiRemediation.js';
import { calculateSecurityScore } from '../services/scoreCalculator.js';
import { sendError, sendSuccess } from '../utils/apiResponse.js';
import { validateLocalhostUrl } from '../utils/localhostValidator.js';
import { pickNativeProjectFolder } from '../utils/nativeFolderPicker.js';
import {
  broadcastScanCancelled,
  getLiveRoomSnapshot,
  setSessionOptions,
} from '../sockets/scanSocket.js';

const TOKEN_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const SESSION_TOKEN_TTL_MS = 10 * 60 * 1000; // 10 menit sesuai Figma 14 & PRD v2.1.0

function isRemoteAgentMode() {
  return process.env.REMOTE_AGENT_MODE === 'true' || process.env.NODE_ENV === 'production';
}

function buildAgentCommands(
  sessionToken,
  localFolderPath = null,
  scanMode = 'DAST_ONLY',
  hasPrecomputedSast = false
) {
  const publicServer = (process.env.PUBLIC_SERVER_URL || '').trim().replace(/\/+$/, '');
  const serverFlag =
    publicServer && publicServer !== 'http://localhost:4000' ? ` --server ${publicServer}` : '';
  const cleanedDir = localFolderPath ? String(localFolderPath).trim().replace(/"/g, '\\"') : '';
  const dirFlag = hasPrecomputedSast
    ? ''
    : cleanedDir
      ? ` --dir "${cleanedDir}"`
      : scanMode === 'HYBRID_DAST_SAST'
        ? ' --pick-dir'
        : '';
  return {
    npxCommand: `npx vibesec-agent --token ${sessionToken}${dirFlag}${serverFlag}`,
    localCommand: `npm run agent -- --token ${sessionToken}${dirFlag}${serverFlag}`,
  };
}

function generateSessionToken() {
  const bytes = crypto.randomBytes(8);
  let partA = '';
  let partB = '';
  for (let i = 0; i < 4; i += 1) {
    partA += TOKEN_ALPHABET[bytes[i] % TOKEN_ALPHABET.length];
    partB += TOKEN_ALPHABET[bytes[i + 4] % TOKEN_ALPHABET.length];
  }
  return `VS-${partA}-${partB}`;
}

function probeSingleHost(host, port, timeoutMs = 2000) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const socket = new net.Socket();
    let settled = false;

    const fail = () => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(new Error('unreachable'));
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({
        reachable: true,
        latencyMs: Math.max(1, Date.now() - start),
      });
    });
    socket.once('timeout', fail);
    socket.once('error', fail);
    socket.connect(port, host);
  });
}

async function probeLocalTcpPort(hostname, port, timeoutMs = 2000) {
  const candidates =
    hostname === 'localhost'
      ? ['127.0.0.1', '::1']
      : [hostname === '[::1]' ? '::1' : hostname];

  try {
    return await Promise.any(candidates.map((h) => probeSingleHost(h, port, timeoutMs)));
  } catch {
    return { reachable: false, latencyMs: null };
  }
}

/**
 * POST /api/scans/pick-local-folder
 * Membuka dialog pemilihan folder OS langsung jika vibesec-server berjalan lokal di laptop pengguna,
 * atau mengarahkan ke dialog File Explorer milik vibesec-agent (--pick-dir) saat berjalan di Docker/VPS.
 */
export async function pickLocalProjectFolder(_req, res, next) {
  try {
    if (isRemoteAgentMode()) {
      return sendSuccess(res, {
        message:
          'Server berjalan di mode Docker/VPS. Pemilihan folder melalui File Explorer akan dibuka otomatis oleh vibesec-agent (--pick-dir) di laptopmu.',
        data: {
          mode: 'AGENT_PICKER',
          supportedOnServer: false,
          cancelled: false,
          path: null,
        },
      });
    }

    const result = await pickNativeProjectFolder();
    if (!result.ok) {
      return sendSuccess(res, {
        message: result.error || 'Dialog folder tidak tersedia di server, gunakan dialog agent (--pick-dir).',
        data: {
          mode: 'AGENT_PICKER',
          supportedOnServer: false,
          cancelled: false,
          path: null,
        },
      });
    }

    return sendSuccess(res, {
      message: result.cancelled
        ? 'Pemilihan folder dibatalkan.'
        : 'Folder proyek lokal berhasil dipilih.',
      data: {
        mode: 'LOCAL_SERVER',
        supportedOnServer: true,
        cancelled: Boolean(result.cancelled),
        path: result.path || null,
      },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * POST /api/scans/check-target (FR-CONN-01 & FR-CONN-02, Figma 03 & 13)
 * Memvalidasi URL localhost dan mengecek cepat apakah port lokal sedang listening.
 */
export async function checkLocalTarget(req, res, next) {
  try {
    const rawUrl = req.body?.targetUrl ?? req.body?.target_url ?? '';
    const urlCheck = validateLocalhostUrl(rawUrl);

    if (!urlCheck.valid) {
      return sendError(res, {
        status: 400,
        message: urlCheck.error,
        error: 'INVALID_LOCALHOST_URL',
      });
    }

    if (isRemoteAgentMode()) {
      return sendSuccess(res, {
        message: `URL localhost valid (port ${urlCheck.port}). Kesiapan port akan diverifikasi langsung oleh Local Agent di laptopmu.`,
        data: {
          normalizedUrl: urlCheck.normalizedUrl,
          port: urlCheck.port,
          reachable: true,
          remoteMode: true,
          latencyMs: null,
          checkedAt: new Date().toISOString(),
        },
      });
    }

    const probe = await probeLocalTcpPort(urlCheck.hostname, urlCheck.port, 2500);

    return sendSuccess(res, {
      message: probe.reachable
        ? `Port ${urlCheck.port} aktif listening (${probe.latencyMs} ms).`
        : `Port ${urlCheck.port} tidak merespons.`,
      data: {
        normalizedUrl: urlCheck.normalizedUrl,
        port: urlCheck.port,
        reachable: probe.reachable,
        remoteMode: false,
        latencyMs: probe.latencyMs,
        checkedAt: new Date().toISOString(),
      },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * POST /api/scans (Protected by requireAuth & requireScanQuota)
 * Membuat sesi pemindaian baru (WAITING_AGENT) dengan session_token unik ber-TTL 10 menit.
 */
export async function createScanSession(req, res, next) {
  try {
    const { projectId, options = {} } = req.body || {};
    const rawName = req.body?.projectName ?? req.body?.project_name ?? '';
    const rawUrl = req.body?.targetUrl ?? req.body?.target_url ?? '';
    const rawScanMode = req.body?.scanMode ?? req.body?.scan_mode ?? options?.scanMode ?? 'DAST_ONLY';
    const rawFolderPath =
      req.body?.localFolderPath ?? req.body?.local_folder_path ?? options?.localFolderPath ?? '';
    const trimmedFolderPath = String(rawFolderPath || '').trim().slice(0, 500) || null;
    const rawPrecomputed = req.body?.precomputedSast && typeof req.body.precomputedSast === 'object'
      ? req.body.precomputedSast
      : null;
    const precomputedSast =
      rawPrecomputed && Array.isArray(rawPrecomputed.findings) && rawPrecomputed.findings.length > 0
        ? {
            folderName: String(rawPrecomputed.folderName || 'project').slice(0, 160),
            detectedStack: String(rawPrecomputed.detectedStack || 'Web Project').slice(0, 100),
            filesScanned: Math.max(0, Math.round(Number(rawPrecomputed.filesScanned || 0))),
            findings: rawPrecomputed.findings.slice(0, 40),
            fingerprint:
              rawPrecomputed.fingerprint && typeof rawPrecomputed.fingerprint === 'object'
                ? rawPrecomputed.fingerprint
                : null,
          }
        : null;
    const pickFolderViaAgent = Boolean(
      !precomputedSast && (req.body?.pickFolderViaAgent ?? options?.pickFolderViaAgent)
    );
    const requestedHybrid =
      rawScanMode === 'HYBRID_DAST_SAST' ||
      Boolean(trimmedFolderPath) ||
      Boolean(precomputedSast) ||
      pickFolderViaAgent;

    let project = null;

    if (projectId) {
      project = await prisma.project.findUnique({ where: { id: String(projectId) } });
      if (!project) {
        return sendError(res, {
          status: 404,
          message: 'Proyek tidak ditemukan.',
          error: 'PROJECT_NOT_FOUND',
        });
      }
      if (project.user_id !== req.user.id && req.user.role !== 'ADMIN') {
        return sendError(res, {
          status: 403,
          message: 'Kamu tidak memiliki izin memindai proyek ini.',
          error: 'FORBIDDEN',
        });
      }
      if (trimmedFolderPath && trimmedFolderPath !== project.local_folder_path) {
        project = await prisma.project.update({
          where: { id: project.id },
          data: { local_folder_path: trimmedFolderPath },
        });
      }
    } else {
      const projectName = String(rawName).trim();
      if (projectName.length < 2 || projectName.length > 120) {
        return sendError(res, {
          status: 400,
          message: 'Nama proyek wajib diisi (minimal 2 dan maksimal 120 karakter).',
          error: 'VALIDATION_ERROR',
        });
      }

      const urlCheck = validateLocalhostUrl(rawUrl);
      if (!urlCheck.valid) {
        return sendError(res, {
          status: 400,
          message: urlCheck.error,
          error: 'INVALID_LOCALHOST_URL',
        });
      }

      // Gunakan proyek yang sudah ada jika user memakai nama & URL yang sama, atau buat baru
      project = await prisma.project.findFirst({
        where: {
          user_id: req.user.id,
          project_name: projectName,
          target_url: urlCheck.normalizedUrl,
        },
      });

      if (!project) {
        project = await prisma.project.create({
          data: {
            user_id: req.user.id,
            project_name: projectName,
            target_url: urlCheck.normalizedUrl,
            primary_port: urlCheck.port,
            local_folder_path: trimmedFolderPath,
          },
        });
      } else if (trimmedFolderPath && trimmedFolderPath !== project.local_folder_path) {
        project = await prisma.project.update({
          where: { id: project.id },
          data: { local_folder_path: trimmedFolderPath },
        });
      }
    }

    const effectiveFolderPath = !requestedHybrid
      ? null
      : precomputedSast
        ? null
        : pickFolderViaAgent
          ? null
          : trimmedFolderPath || project.local_folder_path || null;
    const scanMode = requestedHybrid ? 'HYBRID_DAST_SAST' : 'DAST_ONLY';

    if (precomputedSast?.detectedStack && precomputedSast.detectedStack !== project.detected_stack) {
      project = await prisma.project.update({
        where: { id: project.id },
        data: { detected_stack: precomputedSast.detectedStack },
      });
    }

    const lastScan = await prisma.scanSession.findFirst({
      where: { project_id: project.id },
      orderBy: { scan_number: 'desc' },
      select: { scan_number: true },
    });

    const scanNumber = (lastScan?.scan_number || 0) + 1;
    const sessionToken = generateSessionToken();
    const tokenExpiresAt = new Date(Date.now() + SESSION_TOKEN_TTL_MS);

    const normalizedOptions = {
      backendPortSniffer: options.backendPortSniffer !== false,
      playwrightHeaded: options.playwrightHeaded !== false,
      interactiveLogin: options.skipPostAuth ? false : options.interactiveLogin !== false,
      skipPostAuth: Boolean(options.skipPostAuth),
      scanMode,
      localFolderPath: effectiveFolderPath,
      pickFolderViaAgent: Boolean(
        !precomputedSast &&
          (pickFolderViaAgent || (scanMode === 'HYBRID_DAST_SAST' && !effectiveFolderPath))
      ),
      precomputedSast,
    };

    const session = await prisma.scanSession.create({
      data: {
        project_id: project.id,
        session_token: sessionToken,
        token_expires_at: tokenExpiresAt,
        agent_connected: false,
        scan_number: scanNumber,
        scan_mode: scanMode,
        status: 'WAITING_AGENT',
      },
    });

    // Simpan opsi runtime untuk sesi WebSocket ini
    setSessionOptions(sessionToken, normalizedOptions);
    const { npxCommand, localCommand } = buildAgentCommands(
      sessionToken,
      effectiveFolderPath,
      scanMode,
      Boolean(precomputedSast)
    );

    return sendSuccess(res, {
      status: 201,
      message:
        scanMode === 'HYBRID_DAST_SAST'
          ? 'Sesi audit Hybrid (DAST + Local SAST) dibuat. Jalankan local agent di terminal untuk memulai pemindaian.'
          : 'Sesi audit DAST dibuat. Jalankan local agent di terminal untuk memulai pemindaian.',
      data: {
        session: {
          id: session.id,
          projectId: session.project_id,
          sessionToken: session.session_token,
          tokenExpiresAt: session.token_expires_at,
          agentConnected: session.agent_connected,
          scanNumber: session.scan_number,
          scanMode: session.scan_mode,
          sastFilesScanned: session.sast_files_scanned,
          status: session.status,
          startedAt: session.started_at,
        },
        project: {
          id: project.id,
          projectName: project.project_name,
          targetUrl: project.target_url,
          primaryPort: project.primary_port,
          backendPort: project.backend_port,
          localFolderPath: project.local_folder_path,
          detectedStack: project.detected_stack,
        },
        options: normalizedOptions,
        npxCommand,
        localCommand,
        quota: req.quota,
      },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * GET /api/scans/:id
 * Mengembalikan detail sesi scan + findings + snapshot live WebSocket (jika aktif).
 */
export async function getScanSession(req, res, next) {
  try {
    const { id } = req.params;
    const session = await prisma.scanSession.findUnique({
      where: { id },
      include: {
        project: {
          select: {
            id: true,
            user_id: true,
            project_name: true,
            target_url: true,
            primary_port: true,
            backend_port: true,
            local_folder_path: true,
            detected_stack: true,
          },
        },
        findings: {
          orderBy: [{ status_badge: 'asc' }, { severity: 'asc' }],
        },
      },
    });

    if (!session) {
      return sendError(res, {
        status: 404,
        message: 'Sesi pemindaian tidak ditemukan.',
        error: 'SCAN_NOT_FOUND',
      });
    }

    if (session.project.user_id !== req.user.id && req.user.role !== 'ADMIN') {
      return sendError(res, {
        status: 403,
        message: 'Kamu tidak memiliki izin melihat sesi pemindaian ini.',
        error: 'FORBIDDEN',
      });
    }

    // Auto-expire jika WAITING_AGENT sudah lewat 10 menit
    let currentStatus = session.status;
    if (
      currentStatus === 'WAITING_AGENT' &&
      !session.agent_connected &&
      session.token_expires_at.getTime() < Date.now()
    ) {
      await prisma.scanSession.update({
        where: { id: session.id },
        data: {
          status: 'CANCELLED',
          error_message: 'Token sesi kedaluwarsa (melebihi 10 menit).',
          completed_at: new Date(),
        },
      });
      currentStatus = 'CANCELLED';
    }

    const live = getLiveRoomSnapshot(session.session_token);
    const scoreBreakdown = calculateSecurityScore(session.findings);
    const hasPrecomputedSast = Boolean(live?.hasPrecomputedSast);
    const useAgentPicker = Boolean(live?.options?.pickFolderViaAgent && !hasPrecomputedSast);
    const commandDir =
      session.scan_mode === 'HYBRID_DAST_SAST' && !useAgentPicker && !hasPrecomputedSast
        ? live?.localFolderPath ?? session.project.local_folder_path
        : null;
    const { npxCommand, localCommand } = buildAgentCommands(
      session.session_token,
      commandDir,
      session.scan_mode,
      hasPrecomputedSast
    );

    return sendSuccess(res, {
      message: 'Detail sesi pemindaian berhasil diambil.',
      data: {
        session: {
          id: session.id,
          projectId: session.project_id,
          sessionToken: session.session_token,
          tokenExpiresAt: session.token_expires_at,
          agentConnected: session.agent_connected,
          scanNumber: session.scan_number,
          scanMode: session.scan_mode,
          sastFilesScanned: session.sast_files_scanned,
          status: currentStatus,
          securityScore: session.security_score,
          securityGrade: session.security_grade,
          warningCount: session.warning_count,
          infoCount: session.info_count,
          passCount: session.pass_count,
          durationSeconds: session.duration_seconds,
          llmModelUsed: session.llm_model_used,
          llmSource: session.llm_source,
          cacheHitCount: session.cache_hit_count,
          geminiCallCount: session.gemini_call_count,
          fallbackCount: session.fallback_count,
          aiPromptCopied: session.ai_prompt_copied,
          errorMessage: session.error_message,
          startedAt: session.started_at,
          completedAt: session.completed_at,
        },
        project: {
          id: session.project.id,
          projectName: session.project.project_name,
          targetUrl: session.project.target_url,
          primaryPort: session.project.primary_port,
          backendPort: session.project.backend_port,
          localFolderPath: session.project.local_folder_path,
          detectedStack: session.project.detected_stack,
        },
        findings: session.findings,
        scoreBreakdown,
        geminiConfigured: isGeminiConfigured(),
        live,
        npxCommand,
        localCommand,
      },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * POST /api/scans/:id/cancel
 * Membatalkan sesi yang sedang menunggu atau berjalan tanpa memotong kuota harian.
 */
export async function cancelScanSession(req, res, next) {
  try {
    const { id } = req.params;
    const session = await prisma.scanSession.findUnique({
      where: { id },
      include: {
        project: { select: { user_id: true } },
      },
    });

    if (!session) {
      return sendError(res, {
        status: 404,
        message: 'Sesi pemindaian tidak ditemukan.',
        error: 'SCAN_NOT_FOUND',
      });
    }

    if (session.project.user_id !== req.user.id && req.user.role !== 'ADMIN') {
      return sendError(res, {
        status: 403,
        message: 'Kamu tidak memiliki izin membatalkan sesi ini.',
        error: 'FORBIDDEN',
      });
    }

    if (session.status === 'COMPLETED') {
      return sendError(res, {
        status: 400,
        message: 'Sesi yang sudah selesai tidak dapat dibatalkan.',
        error: 'SCAN_ALREADY_COMPLETED',
      });
    }

    const updated = await prisma.scanSession.update({
      where: { id: session.id },
      data: {
        status: 'CANCELLED',
        error_message: req.body?.reason || 'Sesi dibatalkan oleh pengguna.',
        completed_at: new Date(),
      },
    });

    broadcastScanCancelled(session.session_token, updated.error_message);

    return sendSuccess(res, {
      message: 'Sesi pemindaian dibatalkan. Kuota harian tidak terpotong.',
      data: {
        id: updated.id,
        status: updated.status,
      },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * POST /api/scans/:id/retry-gemini (Figma 16 — Tulis ulang dengan Gemini)
 * Menjalankan ulang 1 panggilan Single-Batch Gemini untuk laporan yang sebelumnya jatuh ke fallback lokal.
 */
export async function retryGeminiRemediation(req, res, next) {
  try {
    if (!isGeminiConfigured()) {
      return sendError(res, {
        status: 503,
        message: 'GEMINI_API_KEY belum dikonfigurasi di server. Isi kunci API Gemini gratis di vibesec-server/.env terlebih dahulu.',
        error: 'GEMINI_NOT_CONFIGURED',
      });
    }

    const { id } = req.params;
    const session = await prisma.scanSession.findUnique({
      where: { id },
      include: {
        project: {
          select: {
            user_id: true,
            project_name: true,
            target_url: true,
            backend_port: true,
            detected_stack: true,
          },
        },
        findings: true,
      },
    });

    if (!session) {
      return sendError(res, {
        status: 404,
        message: 'Sesi pemindaian tidak ditemukan.',
        error: 'SCAN_NOT_FOUND',
      });
    }

    if (session.project.user_id !== req.user.id && req.user.role !== 'ADMIN') {
      return sendError(res, {
        status: 403,
        message: 'Kamu tidak memiliki izin memperbarui laporan ini.',
        error: 'FORBIDDEN',
      });
    }

    if (session.findings.length === 0) {
      return sendError(res, {
        status: 400,
        message: 'Tidak ada temuan pada sesi ini untuk ditulis ulang oleh Gemini.',
        error: 'NO_FINDINGS',
      });
    }

    const { enriched, stats } = await enrichFindingsWithRemediation(session.findings, {
      projectContext: {
        projectName: session.project.project_name,
        targetUrl: session.project.target_url,
        backendPort: session.project.backend_port,
        detectedStack: session.project.detected_stack,
        scanMode: session.scan_mode,
      },
      forceGemini: true,
    });

    if (stats.llmSource !== 'GEMINI') {
      return sendError(res, {
        status: 503,
        message: `Gemini sedang tidak tersedia (${stats.fallbackReason || 'rate limit 429'}). Laporan tetap memakai template lokal yang akurat.`,
        error: 'GEMINI_UNAVAILABLE',
      });
    }

    await prisma.$transaction(async (tx) => {
      for (let i = 0; i < session.findings.length; i += 1) {
        const orig = session.findings[i];
        const nextItem = enriched[i];
        await tx.scanFinding.update({
          where: { id: orig.id },
          data: {
            plain_explanation: nextItem.plain_explanation,
            recommendation: nextItem.recommendation,
            ai_fix_prompt: nextItem.ai_fix_prompt,
            llm_source: nextItem.llm_source,
          },
        });
      }

      await tx.scanSession.update({
        where: { id: session.id },
        data: {
          llm_source: stats.llmSource,
          llm_model_used: stats.llmModelUsed,
          gemini_call_count: { increment: stats.geminiCallCount },
          fallback_count: stats.fallbackCount,
        },
      });
    });

    const refreshedFindings = await prisma.scanFinding.findMany({
      where: { scan_session_id: session.id },
      orderBy: [{ status_badge: 'asc' }, { severity: 'asc' }],
    });

    return sendSuccess(res, {
      message: `Penjelasan & AI Fix Prompt berhasil ditulis ulang menggunakan ${stats.llmModelUsed}.`,
      data: {
        llmSource: stats.llmSource,
        llmModelUsed: stats.llmModelUsed,
        latencyMs: stats.latencyMs,
        findings: refreshedFindings,
      },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * POST /api/scans/:id/track-prompt-copy (Figma 18 — Metrik Salin Prompt 1-Click)
 */
export async function trackPromptCopy(req, res, next) {
  try {
    const { id } = req.params;
    const session = await prisma.scanSession.findUnique({
      where: { id },
      include: { project: { select: { user_id: true } } },
    });

    if (!session) {
      return sendError(res, {
        status: 404,
        message: 'Sesi pemindaian tidak ditemukan.',
        error: 'SCAN_NOT_FOUND',
      });
    }

    if (session.project.user_id !== req.user.id && req.user.role !== 'ADMIN') {
      return sendError(res, {
        status: 403,
        message: 'Akses ditolak.',
        error: 'FORBIDDEN',
      });
    }

    const updated = await prisma.scanSession.update({
      where: { id },
      data: { ai_prompt_copied: { increment: 1 } },
      select: { id: true, ai_prompt_copied: true },
    });

    return sendSuccess(res, {
      message: 'Penyalinan AI Fix Prompt tercatat.',
      data: { aiPromptCopied: updated.ai_prompt_copied },
    });
  } catch (err) {
    return next(err);
  }
}
