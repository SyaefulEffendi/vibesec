import { prisma } from '../config/prisma.js';
import { calculateSecurityScore, getPenaltyForFinding, scoreToGrade } from '../services/scoreCalculator.js';
import { sendError, sendSuccess } from '../utils/apiResponse.js';
import { validateLocalhostUrl } from '../utils/localhostValidator.js';

export { scoreToGrade };

/**
 * GET /api/projects
 * Mengembalikan seluruh proyek milik user beserta statistik ringkasan Dashboard (Figma 03 & 12).
 */
export async function listProjects(req, res, next) {
  try {
    const projects = await prisma.project.findMany({
      where: { user_id: req.user.id },
      orderBy: { updated_at: 'desc' },
      include: {
        scan_sessions: {
          orderBy: { scan_number: 'desc' },
          select: {
            id: true,
            session_token: true,
            scan_number: true,
            scan_mode: true,
            sast_files_scanned: true,
            status: true,
            security_score: true,
            security_grade: true,
            warning_count: true,
            info_count: true,
            pass_count: true,
            duration_seconds: true,
            started_at: true,
            completed_at: true,
          },
        },
      },
    });

    const completedSessions = [];
    let openWarnings = 0;
    let resolvedIssues = 0;
    const latestSessionIds = [];

    const formattedProjects = projects.map((proj) => {
      const completed = proj.scan_sessions.filter((s) => s.status === 'COMPLETED');
      completedSessions.push(
        ...completed.map((s) => ({
          ...s,
          projectId: proj.id,
          projectName: proj.project_name,
          targetUrl: proj.target_url,
          primaryPort: proj.primary_port,
          backendPort: proj.backend_port,
        }))
      );

      const latestCompleted = completed[0] || null;
      const firstCompleted = completed[completed.length - 1] || null;

      if (latestCompleted) {
        openWarnings += latestCompleted.warning_count;
        latestSessionIds.push(latestCompleted.id);
        if (firstCompleted && completed.length > 1) {
          const reduced = firstCompleted.warning_count - latestCompleted.warning_count;
          if (reduced > 0) resolvedIssues += reduced;
        }
      }

      return {
        id: proj.id,
        projectName: proj.project_name,
        targetUrl: proj.target_url,
        primaryPort: proj.primary_port,
        backendPort: proj.backend_port,
        localFolderPath: proj.local_folder_path,
        detectedStack: proj.detected_stack,
        createdAt: proj.created_at,
        updatedAt: proj.updated_at,
        totalScans: proj.scan_sessions.length,
        completedScans: completed.length,
        latestScan: latestCompleted,
        latestAnyScan: proj.scan_sessions[0] || null,
      };
    });

    let openCriticalCount = 0;
    if (latestSessionIds.length > 0) {
      openCriticalCount = await prisma.scanFinding.count({
        where: {
          scan_session_id: { in: latestSessionIds },
          status_badge: 'PERINGATAN',
          severity: 'CRITICAL',
        },
      });
    }

    const totalAudits = completedSessions.length;
    const averageScore =
      totalAudits > 0
        ? Math.round(
            completedSessions.reduce((acc, s) => acc + Number(s.security_score || 0), 0) /
              totalAudits
          )
        : 0;

    completedSessions.sort(
      (a, b) =>
        new Date(b.completed_at || b.started_at).getTime() -
        new Date(a.completed_at || a.started_at).getTime()
    );

    return sendSuccess(res, {
      message: 'Daftar proyek dan ringkasan dashboard berhasil diambil.',
      data: {
        projects: formattedProjects,
        recentAudits: completedSessions.slice(0, 6),
        stats: {
          totalAudits,
          totalProjects: projects.length,
          averageScore,
          averageGrade: totalAudits > 0 ? scoreToGrade(averageScore) : '-',
          openWarnings,
          openCriticalCount,
          resolvedIssues,
        },
      },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * POST /api/projects
 * Membuat proyek baru dengan validasi strict localhost (FR-CONN-01).
 */
export async function createProject(req, res, next) {
  try {
    const rawName = req.body?.projectName ?? req.body?.project_name ?? '';
    const rawUrl = req.body?.targetUrl ?? req.body?.target_url ?? '';
    const rawFolderPath = req.body?.localFolderPath ?? req.body?.local_folder_path ?? '';
    const localFolderPath = String(rawFolderPath).trim().slice(0, 500) || null;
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

    const project = await prisma.project.create({
      data: {
        user_id: req.user.id,
        project_name: projectName,
        target_url: urlCheck.normalizedUrl,
        primary_port: urlCheck.port,
        local_folder_path: localFolderPath,
      },
    });

    return sendSuccess(res, {
      status: 201,
      message: 'Proyek berhasil dibuat.',
      data: {
        project: {
          id: project.id,
          projectName: project.project_name,
          targetUrl: project.target_url,
          primaryPort: project.primary_port,
          backendPort: project.backend_port,
          localFolderPath: project.local_folder_path,
          detectedStack: project.detected_stack,
          createdAt: project.created_at,
        },
      },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * GET /api/projects/:id
 * Mengambil detail proyek beserta riwayat seluruh sesi pemindaiannya (untuk Riwayat Proyek & Before vs After).
 */
export async function getProjectDetail(req, res, next) {
  try {
    const { id } = req.params;
    const project = await prisma.project.findUnique({
      where: { id },
      include: {
        scan_sessions: {
          orderBy: { scan_number: 'desc' },
          include: {
            findings: {
              select: {
                id: true,
                rule_code: true,
                owasp_category: true,
                detection_source: true,
                status_badge: true,
                severity: true,
                check_title: true,
                file_path: true,
                line_number: true,
              },
            },
          },
        },
      },
    });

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
        message: 'Kamu tidak memiliki izin mengakses proyek ini.',
        error: 'FORBIDDEN',
      });
    }

    return sendSuccess(res, {
      message: 'Detail proyek berhasil diambil.',
      data: {
        project: {
          id: project.id,
          projectName: project.project_name,
          targetUrl: project.target_url,
          primaryPort: project.primary_port,
          backendPort: project.backend_port,
          localFolderPath: project.local_folder_path,
          detectedStack: project.detected_stack,
          createdAt: project.created_at,
          updatedAt: project.updated_at,
          scanSessions: project.scan_sessions,
        },
      },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * DELETE /api/projects/:id
 * Menghapus proyek beserta riwayat pemindaiannya (khusus pemilik atau Admin).
 */
export async function deleteProject(req, res, next) {
  try {
    const { id } = req.params;
    const project = await prisma.project.findUnique({
      where: { id },
      select: { id: true, user_id: true, project_name: true },
    });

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
        message: 'Kamu tidak memiliki izin menghapus proyek ini.',
        error: 'FORBIDDEN',
      });
    }

    await prisma.project.delete({ where: { id } });

    return sendSuccess(res, {
      message: `Proyek "${project.project_name}" berhasil dihapus.`,
      data: { id },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * GET /api/projects/:id/compare (FR-REP-03, Figma 06 — Before vs After Validasi Sidang TA)
 * Membandingkan dua sesi COMPLETED (?before=<id>&after=<id>; default Scan pertama vs terbaru).
 */
export async function compareProjectScans(req, res, next) {
  try {
    const { id } = req.params;
    const project = await prisma.project.findUnique({
      where: { id },
      include: {
        scan_sessions: {
          where: { status: 'COMPLETED' },
          orderBy: { scan_number: 'asc' },
          include: {
            findings: {
              orderBy: [{ status_badge: 'asc' }, { severity: 'asc' }],
            },
          },
        },
      },
    });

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
        message: 'Kamu tidak memiliki izin melihat komparasi proyek ini.',
        error: 'FORBIDDEN',
      });
    }

    const completed = project.scan_sessions;
    if (completed.length < 2) {
      return sendSuccess(res, {
        message: 'Proyek membutuhkan minimal 2 sesi audit selesai untuk komparasi Before vs After.',
        data: {
          comparable: false,
          project: {
            id: project.id,
            projectName: project.project_name,
            targetUrl: project.target_url,
            primaryPort: project.primary_port,
            backendPort: project.backend_port,
          },
          availableScans: completed.map((s) => ({
            id: s.id,
            scanNumber: s.scan_number,
            sessionToken: s.session_token,
            securityScore: s.security_score,
            securityGrade: s.security_grade,
            completedAt: s.completed_at,
          })),
        },
      });
    }

    const beforeId = req.query.before ? String(req.query.before) : null;
    const afterId = req.query.after ? String(req.query.after) : null;

    const beforeScan = (beforeId && completed.find((s) => s.id === beforeId)) || completed[0];
    const afterScan =
      (afterId && completed.find((s) => s.id === afterId)) || completed[completed.length - 1];

    const beforeScoreObj = calculateSecurityScore(beforeScan.findings);
    const afterScoreObj = calculateSecurityScore(afterScan.findings);

    // Susun Matriks Verifikasi OWASP (gabungan seluruh rule_code unik antara Scan Before & After)
    const matrixMap = new Map();

    const pickHigherRisk = (current, incoming) => {
      const rank = { PERINGATAN: 3, INFO: 2, LULUS: 1 };
      if (!current) return incoming;
      return (rank[incoming.status_badge] || 0) >= (rank[current.status_badge] || 0)
        ? incoming
        : current;
    };

    for (const f of beforeScan.findings) {
      const existing = matrixMap.get(f.rule_code) || {
        ruleCode: f.rule_code,
        owaspCategory: f.owasp_category,
        checkTitle: f.check_title,
        before: null,
        after: null,
      };
      existing.before = pickHigherRisk(existing.before, f);
      matrixMap.set(f.rule_code, existing);
    }

    for (const f of afterScan.findings) {
      const existing = matrixMap.get(f.rule_code) || {
        ruleCode: f.rule_code,
        owaspCategory: f.owasp_category,
        checkTitle: f.check_title,
        before: null,
        after: null,
      };
      existing.after = pickHigherRisk(existing.after, f);
      matrixMap.set(f.rule_code, existing);
    }

    const matrix = Array.from(matrixMap.values()).map((row) => {
      const beforeStatus = row.before?.status_badge || 'LULUS';
      const afterStatus = row.after?.status_badge || 'LULUS';
      const resolved = beforeStatus === 'PERINGATAN' && afterStatus === 'LULUS';
      const regressed = beforeStatus !== 'PERINGATAN' && afterStatus === 'PERINGATAN';
      const stillOpen = beforeStatus === 'PERINGATAN' && afterStatus === 'PERINGATAN';

      return {
        ruleCode: row.ruleCode,
        owaspCategory: row.owaspCategory,
        detectionSource: row.before?.detection_source || row.after?.detection_source || 'DAST',
        checkTitle: row.before?.check_title || row.after?.check_title || row.ruleCode,
        beforeStatus,
        afterStatus,
        beforePenalty: getPenaltyForFinding(row.before),
        afterPenalty: getPenaltyForFinding(row.after),
        beforeDetail: row.before?.technical_detail || '',
        afterDetail: row.after?.technical_detail || '',
        afterEvidence: row.after?.evidence_payload || row.after?.technical_detail || '',
        resolved,
        regressed,
        stillOpen,
      };
    });

    // Urutkan: teratasi (hijau) dulu -> masih terbuka -> info -> lulus stabil
    matrix.sort((a, b) => {
      const order = (r) => (r.resolved ? 0 : r.stillOpen ? 1 : r.regressed ? 2 : r.afterStatus === 'INFO' ? 3 : 4);
      return order(a) - order(b);
    });

    const totalBeforeWarnings = matrix.filter((r) => r.beforeStatus === 'PERINGATAN').length;
    const resolvedCount = matrix.filter((r) => r.resolved).length;
    const scoreDelta = afterScan.security_score - beforeScan.security_score;

    const formatScanSide = (s, scoreObj) => ({
      id: s.id,
      scanNumber: s.scan_number,
      scanMode: s.scan_mode,
      sastFilesScanned: s.sast_files_scanned,
      sessionToken: s.session_token,
      securityScore: s.security_score,
      securityGrade: s.security_grade,
      warningCount: s.warning_count,
      infoCount: s.info_count,
      passCount: s.pass_count,
      completedAt: s.completed_at,
      aiPromptCopied: s.ai_prompt_copied,
      formulaText: scoreObj.formulaText,
      findings: s.findings,
    });

    return sendSuccess(res, {
      message: 'Komparasi Before vs After berhasil dihitung.',
      data: {
        comparable: true,
        project: {
          id: project.id,
          projectName: project.project_name,
          targetUrl: project.target_url,
          primaryPort: project.primary_port,
          backendPort: project.backend_port,
        },
        availableScans: completed.map((s) => ({
          id: s.id,
          scanNumber: s.scan_number,
          sessionToken: s.session_token,
          securityScore: s.security_score,
          securityGrade: s.security_grade,
          completedAt: s.completed_at,
        })),
        before: formatScanSide(beforeScan, beforeScoreObj),
        after: formatScanSide(afterScan, afterScoreObj),
        delta: {
          scoreDelta,
          fromGrade: beforeScan.security_grade,
          toGrade: afterScan.security_grade,
          resolvedCount,
          totalBeforeWarnings,
          warningDelta: `${beforeScan.warning_count} → ${afterScan.warning_count}`,
          passDelta: `${beforeScan.pass_count} → ${afterScan.pass_count}`,
        },
        matrix,
      },
    });
  } catch (err) {
    return next(err);
  }
}
