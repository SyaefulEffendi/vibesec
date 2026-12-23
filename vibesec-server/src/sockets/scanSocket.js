import jwt from 'jsonwebtoken';
import { prisma } from '../config/prisma.js';
import { AUTH_COOKIE_NAME, parseCookieHeader } from '../middlewares/authMiddleware.js';
import { incrementUserDailyScanCount } from '../middlewares/quotaMiddleware.js';
import { enrichFindingsWithRemediation } from '../services/geminiRemediation.js';
import { calculateSecurityScore } from '../services/scoreCalculator.js';
import { normalizeOwaspCategory, toOwasp2025ShortCode } from '../utils/owaspTaxonomy.js';

const MAX_LOG_ENTRIES = 200;
const AGENT_RECONNECT_WINDOW_MS = 2 * 60 * 1000; // 2 menit sesuai Figma 13
const INVALID_HANDSHAKE_WINDOW_MS = 10 * 60 * 1000;
const MAX_INVALID_HANDSHAKES_PER_IP = 10;

const ALLOWED_AGENT_STATUSES = new Set([
  'SCANNING_PRE_AUTH',
  'WAITING_USER_LOGIN',
  'SCANNING_POST_AUTH',
  'SCANNING_SAST',
  'GENERATING_REPORT',
  'FAILED',
]);

const ALLOWED_DETECTION_SOURCES = new Set(['DAST', 'SAST', 'HYBRID']);
const ALLOWED_SCAN_MODES = new Set(['DAST_ONLY', 'HYBRID_DAST_SAST']);
const ALLOWED_STATUS_BADGES = new Set(['PERINGATAN', 'INFO', 'LULUS']);
const ALLOWED_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE']);

const roomStates = new Map();
const invalidHandshakeTracker = new Map();
let ioInstance = null;

function formatWibHms(date = new Date()) {
  const parts = new Intl.DateTimeFormat('id-ID', {
    timeZone: 'Asia/Jakarta',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).formatToParts(date);
  const hh = parts.find((p) => p.type === 'hour')?.value || '00';
  const mm = parts.find((p) => p.type === 'minute')?.value || '00';
  const ss = parts.find((p) => p.type === 'second')?.value || '00';
  return `${hh}:${mm}:${ss}`;
}

function getOrCreateRoomState(sessionToken) {
  let state = roomStates.get(sessionToken);
  if (!state) {
    state = {
      sessionToken,
      options: {
        backendPortSniffer: true,
        playwrightHeaded: true,
        interactiveLogin: true,
        skipPostAuth: false,
      },
      status: 'WAITING_AGENT',
      scanMode: 'DAST_ONLY',
      localFolderPath: null,
      detectedStack: null,
      sastFilesScanned: 0,
      precomputedSast: null,
      agentSocketId: null,
      agentConnected: false,
      agentVersion: null,
      agentDisconnectedAt: null,
      backendPort: null,
      counts: { warning: 0, info: 0, pass: 0 },
      progress: {
        preAuth: { status: 'pending', detail: 'Menunggu agent...' },
        loginPause: { status: 'pending', detail: 'Menunggu pemeriksaan halaman publik selesai' },
        postAuth: { status: 'pending', detail: 'Menunggu sesi login', percent: 0 },
        sast: { status: 'pending', detail: 'Menunggu analisis kode lokal (opsional)' },
        remediation: { status: 'pending', detail: 'Menunggu hasil pemindaian agent' },
      },
      telemetry: {
        currentUrl: null,
        currentElement: null,
        activePayload: null,
        domDiffCount: 0,
        blacklistSkipped: 0,
        blacklistSamples: [],
      },
      logs: [],
      updatedAt: new Date().toISOString(),
    };
    roomStates.set(sessionToken, state);
  }
  return state;
}

function appendRoomLog(state, { level = 'info', message, owasp = null, badge = null }) {
  const entry = {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    time: formatWibHms(),
    level,
    message: String(message || ''),
    owasp,
    badge,
  };
  state.logs.push(entry);
  if (state.logs.length > MAX_LOG_ENTRIES) {
    state.logs.splice(0, state.logs.length - MAX_LOG_ENTRIES);
  }
  if (badge === 'PERINGATAN') state.counts.warning += 1;
  else if (badge === 'INFO') state.counts.info += 1;
  else if (badge === 'LULUS') state.counts.pass += 1;
  state.updatedAt = new Date().toISOString();
  return entry;
}

function isIpHandshakeBlocked(ip) {
  const now = Date.now();
  const list = (invalidHandshakeTracker.get(ip) || []).filter(
    (ts) => now - ts < INVALID_HANDSHAKE_WINDOW_MS
  );
  invalidHandshakeTracker.set(ip, list);
  return list.length >= MAX_INVALID_HANDSHAKES_PER_IP;
}

function recordInvalidHandshake(ip) {
  const now = Date.now();
  const list = (invalidHandshakeTracker.get(ip) || []).filter(
    (ts) => now - ts < INVALID_HANDSHAKE_WINDOW_MS
  );
  list.push(now);
  invalidHandshakeTracker.set(ip, list);
}

async function authenticateDashboardSocket(token) {
  if (!token || !process.env.JWT_SECRET) return null;
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET, { issuer: 'vibesec-server' });
    const user = await prisma.user.findUnique({
      where: { id: payload.sub },
      select: { id: true, email: true, role: true, is_verified: true, token_version: true },
    });
    if (!user || !user.is_verified || user.token_version !== payload.tv) return null;
    return user;
  } catch {
    return null;
  }
}

export function setSessionOptions(sessionToken, options) {
  const state = getOrCreateRoomState(sessionToken);
  const { precomputedSast = null, ...publicOptions } = options || {};
  state.options = { ...state.options, ...publicOptions };
  if (publicOptions.scanMode && ALLOWED_SCAN_MODES.has(publicOptions.scanMode)) {
    state.scanMode = publicOptions.scanMode;
  }
  if (publicOptions.localFolderPath !== undefined) {
    state.localFolderPath = publicOptions.localFolderPath || null;
  }
  if (precomputedSast && Array.isArray(precomputedSast.findings)) {
    state.precomputedSast = precomputedSast;
    state.detectedStack = precomputedSast.detectedStack || state.detectedStack;
    state.sastFilesScanned = precomputedSast.filesScanned || 0;
  }
  appendRoomLog(state, {
    level: 'system',
    message: `ws:room ${sessionToken} dibuat (${
      state.precomputedSast
        ? `Hybrid · Browser SAST siap (${state.precomputedSast.filesScanned} file)`
        : state.scanMode === 'HYBRID_DAST_SAST'
          ? 'Hybrid DAST + Local SAST'
          : 'Pure DAST'
    }) — menunggu local agent`,
  });
}

export function getLiveRoomSnapshot(sessionToken) {
  const state = roomStates.get(sessionToken);
  if (!state) return null;
  return {
    status: state.status,
    scanMode: state.scanMode,
    localFolderPath: state.localFolderPath,
    detectedStack: state.detectedStack,
    sastFilesScanned: state.sastFilesScanned,
    hasPrecomputedSast: Boolean(state.precomputedSast),
    precomputedFolderName: state.precomputedSast?.folderName || null,
    agentConnected: state.agentConnected,
    agentVersion: state.agentVersion,
    agentDisconnectedAt: state.agentDisconnectedAt,
    backendPort: state.backendPort,
    counts: state.counts,
    progress: state.progress,
    telemetry: state.telemetry,
    options: state.options,
    logs: state.logs,
    updatedAt: state.updatedAt,
  };
}

export function broadcastScanCancelled(sessionToken, reason) {
  const state = roomStates.get(sessionToken);
  if (state) {
    state.status = 'CANCELLED';
    appendRoomLog(state, { level: 'warn', message: reason || 'Sesi dibatalkan.' });
  }
  if (ioInstance) {
    ioInstance.to(`scan:${sessionToken}`).emit('scan:cancelled', {
      sessionToken,
      status: 'CANCELLED',
      reason: reason || 'Sesi dibatalkan oleh pengguna.',
    });
  }
}

export function initScanSocket(io) {
  ioInstance = io;

  io.on('connection', (socket) => {
    socket.on('ping:vibesec', () => {
      socket.emit('pong:vibesec', { ok: true, timestamp: new Date().toISOString() });
    });

    // === 1. DASHBOARD WEB JOIN ROOM (Terautentikasi HttpOnly Cookie / JWT & Ownership Check) ===
    socket.on('dashboard:join', async ({ sessionToken } = {}, ack) => {
      try {
        const handshakeCookies = parseCookieHeader(socket.handshake.headers?.cookie);
        const jwtToken = handshakeCookies[AUTH_COOKIE_NAME] || socket.handshake.auth?.token;
        const user = await authenticateDashboardSocket(jwtToken);
        if (!user) {
          const err = { ok: false, error: 'UNAUTHORIZED', message: 'Sesi login tidak valid.' };
          ack?.(err);
          socket.emit('scan:error', err);
          return;
        }

        const normalizedToken = String(sessionToken || '').trim();
        const session = await prisma.scanSession.findUnique({
          where: { session_token: normalizedToken },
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
          },
        });

        if (!session) {
          const err = { ok: false, error: 'SCAN_NOT_FOUND', message: 'Room sesi scan tidak ditemukan.' };
          ack?.(err);
          socket.emit('scan:error', err);
          return;
        }

        if (session.project.user_id !== user.id && user.role !== 'ADMIN') {
          const err = { ok: false, error: 'FORBIDDEN', message: 'Akses room ditolak.' };
          ack?.(err);
          socket.emit('scan:error', err);
          return;
        }

        const roomName = `scan:${normalizedToken}`;
        await socket.join(roomName);
        socket.data.role = 'dashboard';
        socket.data.userId = user.id;
        socket.data.sessionToken = normalizedToken;

        const state = getOrCreateRoomState(normalizedToken);
        state.status = session.status;
        state.scanMode = session.scan_mode || state.scanMode;
        if (session.project.local_folder_path && !state.localFolderPath) {
          state.localFolderPath = session.project.local_folder_path;
        }
        if (session.project.detected_stack && !state.detectedStack) {
          state.detectedStack = session.project.detected_stack;
        }
        if (session.sast_files_scanned && !state.sastFilesScanned) {
          state.sastFilesScanned = session.sast_files_scanned;
        }
        if (session.project.backend_port && !state.backendPort) {
          state.backendPort = session.project.backend_port;
        }

        const snapshot = getLiveRoomSnapshot(normalizedToken);
        socket.emit('scan:state', {
          sessionId: session.id,
          sessionToken: normalizedToken,
          ...snapshot,
        });
        ack?.({ ok: true, state: snapshot });
      } catch (err) {
        console.error('[scanSocket dashboard:join]', err);
        ack?.({ ok: false, error: 'INTERNAL_ERROR', message: 'Gagal bergabung ke room scan.' });
      }
    });

    // === 2. DASHBOARD INTERACTIVE CONTROLS (Lanjut Fase 2 / Stop) ===
    socket.on('dashboard:resume_post_auth', ({ sessionToken, skipPostAuth = false } = {}) => {
      if (socket.data.role !== 'dashboard' || socket.data.sessionToken !== sessionToken) return;
      const state = getOrCreateRoomState(sessionToken);
      const logEntry = appendRoomLog(state, {
        level: 'success',
        message: skipPostAuth
          ? 'Dashboard mengirim perintah: lewati Fase 2 (aplikasi tanpa login).'
          : 'Dashboard mengirim perintah: lanjutkan pemeriksaan Fase 2 (Post-Auth).',
      });
      io.to(`scan:${sessionToken}`).emit('scan:log', logEntry);
      io.to(`scan:${sessionToken}`).emit('agent:resume_post_auth', {
        sessionToken,
        skipPostAuth: Boolean(skipPostAuth),
      });
    });

    socket.on('dashboard:stop_scan', async ({ sessionToken, savePartial = true } = {}) => {
      if (socket.data.role !== 'dashboard' || socket.data.sessionToken !== sessionToken) return;
      const state = getOrCreateRoomState(sessionToken);
      const logEntry = appendRoomLog(state, {
        level: 'warn',
        message: savePartial
          ? 'Pengguna menghentikan pemindaian dengan aman dan menyimpan hasil sementara.'
          : 'Pengguna membatalkan sesi pemindaian.',
      });
      io.to(`scan:${sessionToken}`).emit('scan:log', logEntry);
      io.to(`scan:${sessionToken}`).emit('agent:stop_scan', {
        sessionToken,
        savePartial: Boolean(savePartial),
      });
    });

    // === 3. LOCAL AGENT HANDSHAKE (TTL 10 Menit + Single-Use Lock + Rate Limit) ===
    socket.on('agent:join', async ({ sessionToken, agentVersion = '2.1.0', isReconnect = false } = {}, ack) => {
      const clientIp = socket.handshake.address || 'unknown';

      if (isIpHandshakeBlocked(clientIp)) {
        const err = {
          ok: false,
          error: 'HANDSHAKE_RATE_LIMITED',
          message: 'Terlalu banyak percobaan token salah. Coba lagi dalam 10 menit.',
        };
        ack?.(err);
        socket.emit('agent:rejected', err);
        return;
      }

      try {
        const normalizedToken = String(sessionToken || '').trim();
        const session = await prisma.scanSession.findUnique({
          where: { session_token: normalizedToken },
          include: {
            project: {
              select: {
                id: true,
                project_name: true,
                target_url: true,
                primary_port: true,
                backend_port: true,
                local_folder_path: true,
                detected_stack: true,
              },
            },
          },
        });

        if (!session) {
          recordInvalidHandshake(clientIp);
          const err = { ok: false, error: 'INVALID_TOKEN', message: 'Token sesi tidak valid.' };
          ack?.(err);
          socket.emit('agent:rejected', err);
          return;
        }

        const state = getOrCreateRoomState(normalizedToken);

        // Cek apakah ini reconnect yang sah (dalam 2 menit setelah putus)
        const canReconnect =
          isReconnect &&
          state.agentDisconnectedAt &&
          Date.now() - state.agentDisconnectedAt <= AGENT_RECONNECT_WINDOW_MS &&
          !['COMPLETED', 'CANCELLED', 'FAILED'].includes(session.status);

        if (!canReconnect) {
          if (session.status !== 'WAITING_AGENT') {
            const err = {
              ok: false,
              error: 'SESSION_NOT_WAITING',
              message: `Sesi sudah berstatus ${session.status} dan tidak bisa digunakan ulang.`,
            };
            ack?.(err);
            socket.emit('agent:rejected', err);
            return;
          }

          if (session.token_expires_at.getTime() < Date.now()) {
            await prisma.scanSession.update({
              where: { id: session.id },
              data: {
                status: 'CANCELLED',
                error_message: 'Token sesi kedaluwarsa (melebihi 10 menit).',
                completed_at: new Date(),
              },
            });
            const err = {
              ok: false,
              error: 'TOKEN_EXPIRED',
              message: 'Token sesi sudah kedaluwarsa (batas 10 menit). Buat sesi baru di dashboard.',
            };
            ack?.(err);
            socket.emit('agent:rejected', err);
            return;
          }

          // Kunci atomik sekali pakai (FR-CONN-03) agar tidak bisa dimasuki 2 agent sekaligus
          const locked = await prisma.scanSession.updateMany({
            where: {
              id: session.id,
              status: 'WAITING_AGENT',
              agent_connected: false,
            },
            data: { agent_connected: true },
          });

          if (locked.count === 0) {
            const err = {
              ok: false,
              error: 'TOKEN_ALREADY_USED',
              message: 'Token sesi sudah digunakan oleh local agent lain.',
            };
            ack?.(err);
            socket.emit('agent:rejected', err);
            return;
          }
        }

        const roomName = `scan:${normalizedToken}`;
        await socket.join(roomName);
        socket.data.role = 'agent';
        socket.data.sessionToken = normalizedToken;
        socket.data.sessionId = session.id;
        socket.data.projectId = session.project.id;

        state.agentSocketId = socket.id;
        state.agentConnected = true;
        state.agentVersion = String(agentVersion);
        state.agentDisconnectedAt = null;

        const joinLog = appendRoomLog(state, {
          level: 'success',
          message: canReconnect
            ? `AGENT_RECONNECTED (v${agentVersion}) — melanjutkan pemindaian.`
            : `ws:join room ${normalizedToken} ✓ — AGENT_READY (v${agentVersion})`,
        });

        const acceptPayload = {
          ok: true,
          sessionId: session.id,
          sessionToken: normalizedToken,
          projectId: session.project.id,
          projectName: session.project.project_name,
          targetUrl: session.project.target_url,
          primaryPort: session.project.primary_port,
          scanMode: session.scan_mode || 'DAST_ONLY',
          localFolderPath:
            session.scan_mode === 'HYBRID_DAST_SAST' &&
            !state.options?.pickFolderViaAgent &&
            !state.precomputedSast
              ? state.localFolderPath || session.project.local_folder_path || null
              : null,
          precomputedSastFingerprint: state.precomputedSast?.fingerprint || null,
          precomputedSastMeta: state.precomputedSast
            ? {
                folderName: state.precomputedSast.folderName,
                detectedStack: state.precomputedSast.detectedStack,
                filesScanned: state.precomputedSast.filesScanned,
                findingsCount: state.precomputedSast.findings.length,
              }
            : null,
          options: state.options,
        };

        ack?.(acceptPayload);
        socket.emit('agent:accepted', acceptPayload);
        io.to(roomName).emit('scan:log', joinLog);
        io.to(roomName).emit('scan:agent_joined', {
          sessionToken: normalizedToken,
          agentVersion: state.agentVersion,
          reconnected: Boolean(canReconnect),
          state: getLiveRoomSnapshot(normalizedToken),
        });
      } catch (err) {
        console.error('[scanSocket agent:join]', err);
        ack?.({ ok: false, error: 'INTERNAL_ERROR', message: 'Gagal memproses handshake agent.' });
      }
    });

    // === 4. LOCAL AGENT STATUS, PROGRESS & LOG STREAMING ===
    socket.on('agent:status', async (payload = {}) => {
      if (socket.data.role !== 'agent') return;
      const sessionToken = socket.data.sessionToken;
      const state = getOrCreateRoomState(sessionToken);

      try {
        if (payload.status && ALLOWED_AGENT_STATUSES.has(payload.status)) {
          state.status = payload.status;
          await prisma.scanSession.update({
            where: { id: socket.data.sessionId },
            data: {
              status: payload.status,
              ...(payload.errorMessage ? { error_message: String(payload.errorMessage) } : {}),
              ...(payload.status === 'FAILED' ? { completed_at: new Date() } : {}),
            },
          });
        }

        if (payload.backendPort && Number.isInteger(Number(payload.backendPort))) {
          const bPort = Number(payload.backendPort);
          state.backendPort = bPort;
          await prisma.project.update({
            where: { id: socket.data.projectId },
            data: { backend_port: bPort },
          });
        }

        if (payload.detectedStack && typeof payload.detectedStack === 'string') {
          const stack = payload.detectedStack.trim().slice(0, 100);
          if (stack) {
            state.detectedStack = stack;
            await prisma.project.update({
              where: { id: socket.data.projectId },
              data: { detected_stack: stack },
            });
          }
        }

        if (payload.localFolderPath && typeof payload.localFolderPath === 'string') {
          const pickedPath = payload.localFolderPath.trim().slice(0, 500);
          if (pickedPath) {
            state.localFolderPath = pickedPath;
            await prisma.project.update({
              where: { id: socket.data.projectId },
              data: { local_folder_path: pickedPath },
            });
          }
        }

        if (payload.sastFilesScanned !== undefined && Number.isFinite(Number(payload.sastFilesScanned))) {
          state.sastFilesScanned = Math.max(0, Math.round(Number(payload.sastFilesScanned)));
        }

        if (payload.progress && typeof payload.progress === 'object') {
          state.progress = {
            ...state.progress,
            ...payload.progress,
          };
        }

        if (payload.telemetry && typeof payload.telemetry === 'object') {
          state.telemetry = {
            ...state.telemetry,
            ...payload.telemetry,
          };
        }

        state.updatedAt = new Date().toISOString();

        io.to(`scan:${sessionToken}`).emit('scan:status_update', {
          sessionToken,
          ...getLiveRoomSnapshot(sessionToken),
        });
      } catch (err) {
        console.error('[scanSocket agent:status]', err);
      }
    });

    socket.on('agent:log', (payload = {}) => {
      if (socket.data.role !== 'agent') return;
      const sessionToken = socket.data.sessionToken;
      const state = getOrCreateRoomState(sessionToken);
      const entry = appendRoomLog(state, {
        level: payload.level || 'info',
        message: payload.message || '',
        owasp: payload.owasp
          ? toOwasp2025ShortCode(payload.owasp, payload.ruleCode) || payload.owasp
          : null,
        badge: payload.badge || null,
      });

      io.to(`scan:${sessionToken}`).emit('scan:log', entry);
      if (payload.badge) {
        io.to(`scan:${sessionToken}`).emit('scan:counts_update', {
          sessionToken,
          counts: state.counts,
        });
      }
    });

    // === 4B. LOCAL AGENT SUBMIT FINDINGS (Score Calculator + Single-Batch Gemini + Cache/Fallback) ===
    socket.on('agent:submit_findings', async (payload = {}, ack) => {
      if (socket.data.role !== 'agent' || !socket.data.sessionId) {
        ack?.({ ok: false, error: 'UNAUTHORIZED', message: 'Koneksi bukan local agent sah.' });
        return;
      }

      const sessionToken = socket.data.sessionToken;
      const sessionId = socket.data.sessionId;
      const state = getOrCreateRoomState(sessionToken);

      try {
        const session = await prisma.scanSession.findUnique({
          where: { id: sessionId },
          include: {
            project: {
              select: {
                id: true,
                user_id: true,
                project_name: true,
                target_url: true,
                backend_port: true,
                detected_stack: true,
              },
            },
          },
        });

        if (!session) {
          ack?.({ ok: false, error: 'SCAN_NOT_FOUND', message: 'Sesi scan tidak ditemukan.' });
          return;
        }

        if (session.status === 'COMPLETED') {
          ack?.({
            ok: true,
            sessionId: session.id,
            score: session.security_score,
            grade: session.security_grade,
            counts: {
              warning: session.warning_count,
              info: session.info_count,
              pass: session.pass_count,
            },
          });
          return;
        }

        const rawFindings = Array.isArray(payload.findings) ? payload.findings : [];
        const agentAlreadyHasSast = rawFindings.some(
          (f) => f && (f.detection_source === 'SAST' || String(f.rule_code || '').startsWith('SAST_'))
        );
        const mergedRawFindings =
          !agentAlreadyHasSast && state.precomputedSast?.findings?.length
            ? [...rawFindings, ...state.precomputedSast.findings]
            : rawFindings;
        const sanitizedFindings = mergedRawFindings
          .map((f) => {
            if (!f) return null;
            const normalizedCategory = normalizeOwaspCategory(f.owasp_category);
            if (
              !normalizedCategory ||
              !ALLOWED_STATUS_BADGES.has(f.status_badge) ||
              !ALLOWED_SEVERITIES.has(f.severity)
            ) {
              return null;
            }
            return {
              rule_code: String(f.rule_code).slice(0, 50),
              owasp_category: normalizedCategory,
              detection_source: ALLOWED_DETECTION_SOURCES.has(f.detection_source)
                ? f.detection_source
                : String(f.rule_code || '').startsWith('SAST_')
                  ? 'SAST'
                  : 'DAST',
              status_badge: f.status_badge,
              severity: f.severity,
              check_title: String(f.check_title || f.rule_code).slice(0, 200),
              technical_detail: String(f.technical_detail || '').slice(0, 2000),
              target_origin: f.target_origin ? String(f.target_origin).slice(0, 120) : null,
              target_url: f.target_url ? String(f.target_url).slice(0, 255) : null,
              element_selector: f.element_selector ? String(f.element_selector).slice(0, 300) : null,
              evidence_payload: f.evidence_payload ? String(f.evidence_payload).slice(0, 2000) : null,
              file_path: f.file_path ? String(f.file_path).replace(/\\/g, '/').slice(0, 500) : null,
              line_number:
                Number.isInteger(Number(f.line_number)) && Number(f.line_number) > 0
                  ? Number(f.line_number)
                  : null,
              code_snippet: f.code_snippet ? String(f.code_snippet).slice(0, 3000) : null,
            };
          })
          .filter(Boolean)
          .slice(0, 120);

        const hasSastFindings = sanitizedFindings.some((f) => f.detection_source !== 'DAST');
        const finalScanMode = ALLOWED_SCAN_MODES.has(payload.scanMode)
          ? payload.scanMode
          : hasSastFindings
            ? 'HYBRID_DAST_SAST'
            : session.scan_mode || 'DAST_ONLY';
        const sastFilesScanned = Math.max(
          0,
          Math.round(
            Number(
              payload.sastFilesScanned ||
                state.precomputedSast?.filesScanned ||
                state.sastFilesScanned ||
                0
            )
          )
        );
        const detectedStack =
          typeof payload.detectedStack === 'string' && payload.detectedStack.trim()
            ? payload.detectedStack.trim().slice(0, 100)
            : state.precomputedSast?.detectedStack ||
              session.project.detected_stack ||
              state.detectedStack ||
              null;

        state.scanMode = finalScanMode;
        state.sastFilesScanned = sastFilesScanned;
        if (detectedStack) state.detectedStack = detectedStack;

        // 1. Hitung skor deterministik & pancarkan progres GENERATING_REPORT (Figma 16)
        const scoreResult = calculateSecurityScore(sanitizedFindings);
        state.status = 'GENERATING_REPORT';
        state.progress = {
          ...state.progress,
          postAuth: { ...state.progress.postAuth, status: 'done', percent: 100 },
          remediation: {
            status: 'active',
            detail: `Skor dihitung: ${scoreResult.score}, grade ${scoreResult.grade} (${scoreResult.formulaText})`,
          },
        };
        io.to(`scan:${sessionToken}`).emit('scan:status_update', {
          sessionToken,
          ...getLiveRoomSnapshot(sessionToken),
        });

        // 2. Remediasi hemat kuota: Cache -> Single-Batch Google Gemini -> Fallback kamus lokal
        const { enriched, stats: llmStats } = await enrichFindingsWithRemediation(
          sanitizedFindings,
          {
            projectContext: {
              projectName: session.project.project_name,
              targetUrl: session.project.target_url,
              backendPort: session.project.backend_port,
              detectedStack,
              scanMode: finalScanMode,
            },
            onStage: ({ message }) => {
              state.progress = {
                ...state.progress,
                remediation: { status: 'active', detail: message },
              };
              const stageLog = appendRoomLog(state, { level: 'info', message });
              io.to(`scan:${sessionToken}`).emit('scan:log', stageLog);
              io.to(`scan:${sessionToken}`).emit('scan:status_update', {
                sessionToken,
                ...getLiveRoomSnapshot(sessionToken),
              });
            },
          }
        );

        const rowsToInsert = enriched.map((f) => ({
          scan_session_id: sessionId,
          rule_code: f.rule_code,
          owasp_category: f.owasp_category,
          detection_source: f.detection_source || 'DAST',
          status_badge: f.status_badge,
          severity: f.severity,
          check_title: f.check_title,
          technical_detail: f.technical_detail,
          target_origin: f.target_origin,
          target_url: f.target_url,
          element_selector: f.element_selector,
          evidence_payload: f.evidence_payload,
          file_path: f.file_path,
          line_number: f.line_number,
          code_snippet: f.code_snippet,
          plain_explanation: f.plain_explanation,
          recommendation: f.recommendation,
          ai_fix_prompt: f.ai_fix_prompt,
          llm_source: f.llm_source,
        }));

        const { warning: warningCount, info: infoCount, pass: passCount } = scoreResult.counts;
        const durationSeconds = Math.max(
          1,
          Number(payload.durationSeconds) ||
            Math.round((Date.now() - session.started_at.getTime()) / 1000)
        );

        await prisma.$transaction(async (tx) => {
          await tx.scanFinding.deleteMany({ where: { scan_session_id: sessionId } });
          if (rowsToInsert.length > 0) {
            await tx.scanFinding.createMany({ data: rowsToInsert });
          }
          if (detectedStack) {
            await tx.project.update({
              where: { id: session.project.id },
              data: { detected_stack: detectedStack },
            });
          }
          await tx.scanSession.update({
            where: { id: sessionId },
            data: {
              status: 'COMPLETED',
              scan_mode: finalScanMode,
              sast_files_scanned: sastFilesScanned,
              security_score: scoreResult.score,
              security_grade: scoreResult.grade,
              warning_count: warningCount,
              info_count: infoCount,
              pass_count: passCount,
              duration_seconds: durationSeconds,
              llm_source: llmStats.llmSource,
              llm_model_used: llmStats.llmModelUsed,
              cache_hit_count: llmStats.cacheHitCount,
              gemini_call_count: llmStats.geminiCallCount,
              fallback_count: llmStats.fallbackCount,
              completed_at: new Date(),
            },
          });
        });

        // Potong kuota harian hanya setelah status COMPLETED (PRD Rule #7)
        await incrementUserDailyScanCount(session.project.user_id);

        state.status = 'COMPLETED';
        state.counts = { warning: warningCount, info: infoCount, pass: passCount };
        state.progress = {
          ...state.progress,
          postAuth: { ...state.progress.postAuth, status: 'done', percent: 100 },
          remediation: {
            status: 'done',
            detail: `Skor ${scoreResult.score} (Grade ${scoreResult.grade}) · VibeSec Agent`,
          },
        };
        const doneLog = appendRoomLog(state, {
          level: 'success',
          message: `Audit selesai! Skor ${scoreResult.score} (${scoreResult.grade}) — Peringatan ${warningCount}, Info ${infoCount}, Lulus ${passCount} (${durationSeconds} dtk · VibeSec Agent).`,
        });

        const clientOrigin = (process.env.CLIENT_ORIGIN || 'http://localhost:5173').split(',')[0].trim();
        const reportUrl = `${clientOrigin}/scans/${sessionId}/report`;

        io.to(`scan:${sessionToken}`).emit('scan:log', doneLog);
        io.to(`scan:${sessionToken}`).emit('scan:completed', {
          sessionId,
          sessionToken,
          status: 'COMPLETED',
          score: scoreResult.score,
          grade: scoreResult.grade,
          counts: state.counts,
          durationSeconds,
          llmSource: llmStats.llmSource,
          llmModelUsed: llmStats.llmModelUsed,
          reportUrl,
          state: getLiveRoomSnapshot(sessionToken),
        });

        ack?.({
          ok: true,
          sessionId,
          score: scoreResult.score,
          grade: scoreResult.grade,
          counts: state.counts,
          durationSeconds,
          llmSource: llmStats.llmSource,
          llmModelUsed: llmStats.llmModelUsed,
          reportUrl,
        });
      } catch (err) {
        console.error('[scanSocket agent:submit_findings]', err);
        ack?.({ ok: false, error: 'SUBMIT_FAILED', message: 'Gagal memproses hasil temuan di server.' });
      }
    });

    // === 5. DISCONNECT HANDLING (Trigger Figma 13 Reconnect Banner) ===
    socket.on('disconnect', () => {
      if (socket.data.role !== 'agent' || !socket.data.sessionToken) return;
      const sessionToken = socket.data.sessionToken;
      const state = roomStates.get(sessionToken);
      if (!state || state.agentSocketId !== socket.id) return;

      state.agentConnected = false;
      state.agentSocketId = null;

      if (!['COMPLETED', 'CANCELLED', 'FAILED'].includes(state.status)) {
        state.agentDisconnectedAt = Date.now();
        const logEntry = appendRoomLog(state, {
          level: 'warn',
          message: 'Koneksi local agent terputus sementara — menunggu sambung ulang (maks 2 menit).',
        });
        io.to(`scan:${sessionToken}`).emit('scan:log', logEntry);
        io.to(`scan:${sessionToken}`).emit('scan:agent_disconnected', {
          sessionToken,
          disconnectedAt: new Date(state.agentDisconnectedAt).toISOString(),
          reconnectWindowSeconds: 120,
          status: state.status,
        });
      }
    });
  });
}
