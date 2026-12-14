import { prisma } from '../config/prisma.js';
import { sendError, sendSuccess } from '../utils/apiResponse.js';
import { validateLocalhostUrl } from '../utils/localhostValidator.js';

export function scoreToGrade(score) {
  const s = Number(score || 0);
  if (s >= 90) return 'A';
  if (s >= 80) return 'B';
  if (s >= 70) return 'C';
  if (s >= 60) return 'D';
  if (s >= 40) return 'E';
  return 'F';
}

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
                status_badge: true,
                severity: true,
                check_title: true,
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
