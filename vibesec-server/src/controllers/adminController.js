import { getGeminiModelChain, isGeminiConfigured } from '../config/gemini.js';
import { prisma } from '../config/prisma.js';
import { ACTIVE_SCAN_STATUSES, getUserQuotaStatus } from '../middlewares/quotaMiddleware.js';
import { sendError, sendSuccess } from '../utils/apiResponse.js';
import { getTodayWibDateString } from '../utils/wibDate.js';

const OWASP_LABELS = {
  A01_BROKEN_ACCESS_CONTROL: 'A01 Broken Access',
  A02_CRYPTOGRAPHIC_FAILURES: 'A02 Crypto & Secrets',
  A03_INJECTION: 'A03 Injection',
  A05_SECURITY_MISCONFIGURATION: 'A05 Misconfig',
  A07_AUTH_FAILURES: 'A07 Auth',
};

function escapeCsvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  // Cegah CSV formula injection saat dibuka di Excel (kecuali angka negatif murni)
  if (/^[=+@\t\r]/.test(str) || (/^-/.test(str) && !/^-\d+(\.\d+)?$/.test(str))) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function buildCsv(headers, rows) {
  const bom = '\uFEFF'; // UTF-8 BOM agar Excel Windows membaca karakter Indonesia & simbol dengan rapi
  const lines = [
    headers.map(escapeCsvCell).join(','),
    ...rows.map((row) => row.map(escapeCsvCell).join(',')),
  ];
  return bom + lines.join('\r\n');
}

function computeAccuracyMatrix(groundTruths, scan) {
  if (!scan) {
    return {
      evaluated: false,
      metrics: { tp: 0, fp: 0, fn: 0, tn: 0, precision: 0, recall: 0, f1Score: 0 },
      rows: groundTruths.map((gt) => ({
        ruleCode: gt.rule_code,
        owaspCategory: gt.owasp_category,
        scenarioTitle: gt.scenario_title,
        targetEndpoint: gt.target_endpoint,
        expectedWarning: gt.expected_warning,
        detectedStatus: null,
        classification: 'PENDING',
        evidence: '-',
      })),
      extraFalsePositives: [],
      sastSummary: { total: 0, warnings: 0, passes: 0, items: [] },
    };
  }

  const allFindings = scan.findings || [];
  const dastFindings = allFindings.filter(
    (f) => f.detection_source !== 'SAST' && !String(f.rule_code || '').startsWith('SAST_')
  );
  const sastFindings = allFindings.filter(
    (f) => f.detection_source === 'SAST' || String(f.rule_code || '').startsWith('SAST_')
  );

  const findingsByRule = new Map();
  const statusRank = { PERINGATAN: 3, INFO: 2, LULUS: 1 };

  for (const f of dastFindings) {
    const existing = findingsByRule.get(f.rule_code);
    if (!existing || (statusRank[f.status_badge] || 0) > (statusRank[existing.status_badge] || 0)) {
      findingsByRule.set(f.rule_code, f);
    }
  }

  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;

  const gtRuleCodes = new Set(groundTruths.map((g) => g.rule_code));
  const rows = groundTruths.map((gt) => {
    const found = findingsByRule.get(gt.rule_code);
    const detectedWarning = found?.status_badge === 'PERINGATAN';

    let classification;
    if (gt.expected_warning && detectedWarning) {
      tp += 1;
      classification = 'TP';
    } else if (gt.expected_warning && !detectedWarning) {
      fn += 1;
      classification = 'FN';
    } else if (!gt.expected_warning && detectedWarning) {
      fp += 1;
      classification = 'FP';
    } else {
      tn += 1;
      classification = 'TN';
    }

    return {
      ruleCode: gt.rule_code,
      owaspCategory: gt.owasp_category,
      scenarioTitle: gt.scenario_title,
      targetEndpoint: gt.target_endpoint,
      expectedWarning: gt.expected_warning,
      detectedStatus: found?.status_badge || 'TIDAK_TERDETEKSI',
      classification,
      evidence: found?.evidence_payload || found?.technical_detail || '-',
    };
  });

  // Hitung False Positive tambahan bila scanner memicu PERINGATAN di luar daftar ground truth
  const extraFalsePositives = [];
  for (const [ruleCode, f] of findingsByRule.entries()) {
    if (f.status_badge === 'PERINGATAN' && !gtRuleCodes.has(ruleCode)) {
      fp += 1;
      extraFalsePositives.push({
        ruleCode,
        owaspCategory: f.owasp_category,
        scenarioTitle: f.check_title,
        targetEndpoint: f.target_url || f.target_origin || '-',
        expectedWarning: false,
        detectedStatus: 'PERINGATAN',
        classification: 'FP',
        evidence: f.evidence_payload || f.technical_detail || '-',
      });
    }
  }

  const precision = tp + fp > 0 ? Number(((tp / (tp + fp)) * 100).toFixed(2)) : 0;
  const recall = tp + fn > 0 ? Number(((tp / (tp + fn)) * 100).toFixed(2)) : 0;
  const f1Score =
    precision + recall > 0
      ? Number(((2 * precision * recall) / (precision + recall)).toFixed(2))
      : 0;

  return {
    evaluated: true,
    metrics: { tp, fp, fn, tn, precision, recall, f1Score },
    rows: [...rows, ...extraFalsePositives],
    extraFalsePositives,
    sastSummary: {
      total: sastFindings.length,
      warnings: sastFindings.filter((f) => f.status_badge === 'PERINGATAN').length,
      passes: sastFindings.filter((f) => f.status_badge === 'LULUS').length,
      items: sastFindings.map((f) => ({
        ruleCode: f.rule_code,
        owaspCategory: f.owasp_category,
        statusBadge: f.status_badge,
        severity: f.severity,
        checkTitle: f.check_title,
        filePath: f.file_path,
        lineNumber: f.line_number,
      })),
    },
  };
}

/**
 * GET /api/admin/overview (Figma 19 — Panel Admin Monitoring & Kuota & Efisiensi Gemini)
 */
export async function getAdminOverview(_req, res, next) {
  try {
    const [users, totalProjects, sessions, cacheEntriesCount, warningByCategory] = await Promise.all([
      prisma.user.findMany({
        orderBy: { created_at: 'desc' },
        include: {
          projects: {
            select: {
              id: true,
              scan_sessions: {
                select: { status: true },
              },
            },
          },
        },
      }),
      prisma.project.count(),
      prisma.scanSession.findMany({
        orderBy: { started_at: 'desc' },
        take: 100,
        include: {
          project: {
            select: {
              project_name: true,
              target_url: true,
              backend_port: true,
              user: { select: { full_name: true, email: true } },
            },
          },
        },
      }),
      prisma.remediationCache.count(),
      prisma.scanFinding.groupBy({
        by: ['owasp_category'],
        where: { status_badge: 'PERINGATAN' },
        _count: { id: true },
      }),
    ]);

    const completedSessions = sessions.filter((s) => s.status === 'COMPLETED');
    const activeScans = sessions.filter((s) => ACTIVE_SCAN_STATUSES.includes(s.status)).length;
    const failedScans = sessions.filter((s) => s.status === 'FAILED').length;

    const avgScore =
      completedSessions.length > 0
        ? Math.round(
            completedSessions.reduce((acc, s) => acc + Number(s.security_score || 0), 0) /
              completedSessions.length
          )
        : 0;

    const durations = completedSessions
      .map((s) => Number(s.duration_seconds || 0))
      .filter((d) => d > 0);
    const avgDurationSeconds =
      durations.length > 0
        ? Math.round(durations.reduce((acc, d) => acc + d, 0) / durations.length)
        : 0;

    const totalCacheHits = completedSessions.reduce((a, s) => a + Number(s.cache_hit_count || 0), 0);
    const totalGeminiCalls = completedSessions.reduce(
      (a, s) => a + Number(s.gemini_call_count || 0),
      0
    );
    const totalFallbacks = completedSessions.reduce((a, s) => a + Number(s.fallback_count || 0), 0);
    const totalPromptsCopied = completedSessions.reduce(
      (a, s) => a + Number(s.ai_prompt_copied || 0),
      0
    );
    const totalFindingsProcessed = completedSessions.reduce(
      (a, s) => a + Number(s.warning_count + s.info_count + s.pass_count),
      0
    );
    const cacheHitRatePercent =
      totalFindingsProcessed > 0
        ? Number(((totalCacheHits / totalFindingsProcessed) * 100).toFixed(1))
        : 0;

    const formattedUsers = users.map((u) => {
      const quota = getUserQuotaStatus(u);
      const completedCount = u.projects.reduce(
        (sum, p) => sum + p.scan_sessions.filter((s) => s.status === 'COMPLETED').length,
        0
      );
      return {
        id: u.id,
        fullName: u.full_name,
        email: u.email,
        role: u.role,
        isVerified: u.is_verified,
        projectsCount: u.projects.length,
        completedScansCount: completedCount,
        quota,
        createdAt: u.created_at,
      };
    });

    const recentScans = sessions.slice(0, 20).map((s) => ({
      id: s.id,
      sessionToken: s.session_token,
      scanNumber: s.scan_number,
      scanMode: s.scan_mode,
      sastFilesScanned: s.sast_files_scanned,
      projectName: s.project.project_name,
      targetUrl: s.project.target_url,
      backendPort: s.project.backend_port,
      userName: s.project.user.full_name,
      userEmail: s.project.user.email,
      status: s.status,
      securityScore: s.security_score,
      securityGrade: s.security_grade,
      warningCount: s.warning_count,
      infoCount: s.info_count,
      passCount: s.pass_count,
      durationSeconds: s.duration_seconds,
      llmSource: s.llm_source,
      llmModelUsed: s.llm_model_used,
      cacheHitCount: s.cache_hit_count,
      geminiCallCount: s.gemini_call_count,
      fallbackCount: s.fallback_count,
      aiPromptCopied: s.ai_prompt_copied,
      startedAt: s.started_at,
      completedAt: s.completed_at,
    }));

    const distMap = new Map(warningByCategory.map((row) => [row.owasp_category, row._count.id]));
    const owaspDistribution = Object.entries(OWASP_LABELS).map(([cat, label]) => ({
      category: cat,
      shortCode: cat.slice(0, 3),
      label,
      warnings: distMap.get(cat) || 0,
    }));

    return sendSuccess(res, {
      message: 'Ringkasan Panel Admin berhasil diambil.',
      data: {
        kpis: {
          totalUsers: users.length,
          verifiedUsers: users.filter((u) => u.is_verified).length,
          adminCount: users.filter((u) => u.role === 'ADMIN').length,
          totalProjects,
          totalScans: sessions.length,
          completedScans: completedSessions.length,
          hybridScans: completedSessions.filter((s) => s.scan_mode === 'HYBRID_DAST_SAST').length,
          activeScans,
          failedScans,
          avgScore,
          avgDurationSeconds,
          totalPromptsCopied,
          remediationCacheEntries: cacheEntriesCount,
          totalCacheHits,
          totalGeminiCalls,
          totalFallbacks,
          cacheHitRatePercent,
          geminiConfigured: isGeminiConfigured(),
          geminiModelChain: getGeminiModelChain(),
          todayWib: getTodayWibDateString(),
        },
        owaspDistribution,
        users: formattedUsers,
        recentScans,
      },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * GET /api/admin/accuracy (Figma 19 — Evaluasi Akurasi Precision, Recall, F1-Score Bab 4 TA)
 */
export async function getAdminAccuracy(req, res, next) {
  try {
    const requestedScanId = req.query.scanId ? String(req.query.scanId).trim() : null;

    const [groundTruths, completedScans] = await Promise.all([
      prisma.accuracyGroundTruth.findMany({ orderBy: { id: 'asc' } }),
      prisma.scanSession.findMany({
        where: { status: 'COMPLETED' },
        orderBy: { completed_at: 'desc' },
        take: 30,
        include: {
          project: { select: { project_name: true, target_url: true, primary_port: true } },
        },
      }),
    ]);

    let targetScanSummary = null;
    if (requestedScanId) {
      targetScanSummary = completedScans.find((s) => s.id === requestedScanId) || null;
    } else {
      // Prioritaskan scan terbaru yang menargetkan :3000 / TugasKu / vulnerable-test-app
      targetScanSummary =
        completedScans.find(
          (s) =>
            s.project.primary_port === 3000 ||
            /tugasku|vulnerable/i.test(s.project.project_name)
        ) ||
        completedScans[0] ||
        null;
    }

    let selectedScanFull = null;
    if (targetScanSummary) {
      selectedScanFull = await prisma.scanSession.findUnique({
        where: { id: targetScanSummary.id },
        include: {
          project: { select: { project_name: true, target_url: true, backend_port: true } },
          findings: true,
        },
      });
    }

    const evaluation = computeAccuracyMatrix(groundTruths, selectedScanFull);

    return sendSuccess(res, {
      message: 'Evaluasi akurasi Precision, Recall, dan F1-Score berhasil dihitung.',
      data: {
        groundTruthCount: groundTruths.length,
        selectedScan: selectedScanFull
          ? {
              id: selectedScanFull.id,
              sessionToken: selectedScanFull.session_token,
              scanNumber: selectedScanFull.scan_number,
              scanMode: selectedScanFull.scan_mode,
              sastFilesScanned: selectedScanFull.sast_files_scanned,
              projectName: selectedScanFull.project.project_name,
              targetUrl: selectedScanFull.project.target_url,
              securityScore: selectedScanFull.security_score,
              securityGrade: selectedScanFull.security_grade,
              durationSeconds: selectedScanFull.duration_seconds,
              completedAt: selectedScanFull.completed_at,
            }
          : null,
        availableScans: completedScans.map((s) => ({
          id: s.id,
          sessionToken: s.session_token,
          scanNumber: s.scan_number,
          scanMode: s.scan_mode,
          sastFilesScanned: s.sast_files_scanned,
          projectName: s.project.project_name,
          targetUrl: s.project.target_url,
          securityScore: s.security_score,
          securityGrade: s.security_grade,
          warningCount: s.warning_count,
          completedAt: s.completed_at,
        })),
        ...evaluation,
      },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * POST /api/admin/users/:id/reset-quota
 * Mereset daily_scan_count user ke 0 untuk kebutuhan demo atau dukungan.
 */
export async function resetUserDailyQuota(req, res, next) {
  try {
    const { id } = req.params;
    const updated = await prisma.user.update({
      where: { id },
      data: { daily_scan_count: 0 },
      select: { id: true, full_name: true, email: true, role: true, daily_scan_count: true },
    });

    return sendSuccess(res, {
      message: `Kuota harian untuk ${updated.email} berhasil direset ke 0.`,
      data: { user: updated },
    });
  } catch (err) {
    if (err?.code === 'P2025') {
      return sendError(res, { status: 404, message: 'Pengguna tidak ditemukan.', error: 'NOT_FOUND' });
    }
    return next(err);
  }
}

/**
 * GET /api/admin/export-csv?type=accuracy|scans|users&scanId=...
 * Ekspor CSV siap lampiran Bab 4 Tugas Akhir (UTF-8 BOM untuk Excel).
 */
export async function exportAdminCsv(req, res, next) {
  try {
    const type = String(req.query.type || 'accuracy').toLowerCase();
    const today = getTodayWibDateString();

    if (type === 'scans') {
      const sessions = await prisma.scanSession.findMany({
        orderBy: { started_at: 'desc' },
        include: {
          project: {
            select: {
              project_name: true,
              target_url: true,
              backend_port: true,
              user: { select: { email: true } },
            },
          },
        },
      });

      const csv = buildCsv(
        [
          'Session Token',
          'Proyek',
          'Email Pengguna',
          'Target URL',
          'Backend Port',
          'Scan #',
          'Mode Audit',
          'File SAST',
          'Status',
          'Skor',
          'Grade',
          'Peringatan',
          'Info',
          'Lulus',
          'Durasi (detik)',
          'LLM Source',
          'Model LLM',
          'Cache Hit',
          'Gemini Call',
          'Prompt Disalin',
          'Waktu Selesai',
        ],
        sessions.map((s) => [
          s.session_token,
          s.project.project_name,
          s.project.user.email,
          s.project.target_url,
          s.project.backend_port || '-',
          s.scan_number,
          s.scan_mode || 'DAST_ONLY',
          s.sast_files_scanned ?? 0,
          s.status,
          s.security_score,
          s.security_grade,
          s.warning_count,
          s.info_count,
          s.pass_count,
          s.duration_seconds ?? '-',
          s.llm_source || '-',
          s.llm_model_used || '-',
          s.cache_hit_count,
          s.gemini_call_count,
          s.ai_prompt_copied,
          s.completed_at ? s.completed_at.toISOString() : '-',
        ])
      );

      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="vibesec-scans-${today}.csv"`);
      return res.send(csv);
    }

    if (type === 'users') {
      const users = await prisma.user.findMany({
        orderBy: { created_at: 'desc' },
        include: { projects: { select: { id: true } } },
      });

      const csv = buildCsv(
        ['Nama Lengkap', 'Email', 'Role', 'Terverifikasi', 'Jumlah Proyek', 'Scan Hari Ini', 'Tanggal Daftar'],
        users.map((u) => {
          const q = getUserQuotaStatus(u);
          return [
            u.full_name,
            u.email,
            u.role,
            u.is_verified ? 'YA' : 'BELUM',
            u.projects.length,
            q.used,
            u.created_at.toISOString(),
          ];
        })
      );

      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="vibesec-users-${today}.csv"`);
      return res.send(csv);
    }

    // Default: type === 'accuracy' (Matriks Confusion + Precision/Recall/F1 untuk Bab 4 TA)
    const scanId = req.query.scanId ? String(req.query.scanId).trim() : null;
    const groundTruths = await prisma.accuracyGroundTruth.findMany({ orderBy: { id: 'asc' } });

    let scan = null;
    if (scanId) {
      scan = await prisma.scanSession.findUnique({
        where: { id: scanId },
        include: { project: true, findings: true },
      });
    } else {
      scan = await prisma.scanSession.findFirst({
        where: { status: 'COMPLETED' },
        orderBy: { completed_at: 'desc' },
        include: { project: true, findings: true },
      });
    }

    const evalRes = computeAccuracyMatrix(groundTruths, scan);
    const { tp, fp, fn, tn, precision, recall, f1Score } = evalRes.metrics;

    const csv = buildCsv(
      [
        'Rule Code',
        'Kategori OWASP',
        'Skenario Ground Truth',
        'Endpoint Target',
        'Harapan Rentan (Ground Truth)',
        'Status Terdeteksi VibeSec',
        'Klasifikasi (TP/FP/FN/TN)',
        'Bukti Teknis',
      ],
      [
        ...evalRes.rows.map((r) => [
          r.ruleCode,
          r.owaspCategory,
          r.scenarioTitle,
          r.targetEndpoint,
          r.expectedWarning ? 'PERINGATAN' : 'LULUS',
          r.detectedStatus || '-',
          r.classification,
          r.evidence,
        ]),
        [],
        ['RINGKASAN METRIK AKURASI', `Scan: ${scan?.session_token || '-'}`, `Proyek: ${scan?.project?.project_name || '-'}`, `TP=${tp}`, `FP=${fp}`, `FN=${fn}`, `TN=${tn}`, ''],
        ['PRECISION (%)', `${precision}%`, 'RECALL (%)', `${recall}%`, 'F1-SCORE (%)', `${f1Score}%`, `Skor: ${scan?.security_score ?? '-'}`, `Durasi: ${scan?.duration_seconds ?? '-'} dtk`],
      ]
    );

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="vibesec-accuracy-bab4-${today}.csv"`);
    return res.send(csv);
  } catch (err) {
    return next(err);
  }
}
