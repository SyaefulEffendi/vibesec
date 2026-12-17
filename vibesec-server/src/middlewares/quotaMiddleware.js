import { prisma } from '../config/prisma.js';
import { sendError } from '../utils/apiResponse.js';
import {
  formatDbDateToYmd,
  getTodayWibDateString,
  getTodayWibDbDate,
} from '../utils/wibDate.js';

export const MAX_DAILY_SCANS = 5;

export const ACTIVE_SCAN_STATUSES = [
  'WAITING_AGENT',
  'SCANNING_PRE_AUTH',
  'WAITING_USER_LOGIN',
  'SCANNING_POST_AUTH',
  'SCANNING_SAST',
  'GENERATING_REPORT',
];

/**
 * Menghitung status kuota harian berdasarkan tanggal WIB (Asia/Jakarta).
 * Reset otomatis terjadi saat berganti hari pada 00:00 WIB (FR-AUTH-03).
 */
export function getUserQuotaStatus(user, now = new Date()) {
  const todayWib = getTodayWibDateString(now);
  const lastScanYmd = formatDbDateToYmd(user.last_scan_date);
  const usedToday = lastScanYmd === todayWib ? Number(user.daily_scan_count || 0) : 0;
  const isAdmin = user.role === 'ADMIN';

  return {
    role: user.role,
    unlimited: isAdmin,
    limit: isAdmin ? null : MAX_DAILY_SCANS,
    used: usedToday,
    remaining: isAdmin ? null : Math.max(0, MAX_DAILY_SCANS - usedToday),
    dateWib: todayWib,
    resetAtLabel: '00:00 WIB',
  };
}

/**
 * Menutup otomatis sesi WAITING_AGENT yang token-nya sudah melewati TTL 10 menit
 * agar tidak mengunci kuota/sesi aktif pengguna secara permanen.
 */
export async function expireStaleWaitingSessions(userId) {
  await prisma.scanSession.updateMany({
    where: {
      status: 'WAITING_AGENT',
      token_expires_at: { lt: new Date() },
      project: { user_id: userId },
    },
    data: {
      status: 'CANCELLED',
      error_message: 'Token sesi kedaluwarsa (melebihi 10 menit tanpa koneksi agent).',
      completed_at: new Date(),
    },
  });
}

export async function findActiveScanSessionForUser(userId) {
  await expireStaleWaitingSessions(userId);
  return prisma.scanSession.findFirst({
    where: {
      status: { in: ACTIVE_SCAN_STATUSES },
      project: { user_id: userId },
    },
    orderBy: { started_at: 'desc' },
    select: {
      id: true,
      session_token: true,
      status: true,
      scan_number: true,
      started_at: true,
      token_expires_at: true,
      project: {
        select: {
          id: true,
          project_name: true,
          target_url: true,
        },
      },
    },
  });
}

/**
 * Dipanggil ketika sesi scan berhasil selesai (COMPLETED) untuk mencatat
 * pemakaian kuota harian sesuai tanggal WIB (gagal/dibatalkan tidak memotong kuota).
 */
export async function incrementUserDailyScanCount(userId, now = new Date()) {
  const todayWib = getTodayWibDateString(now);
  const todayDbDate = getTodayWibDbDate(now);

  return prisma.$transaction(async (tx) => {
    const user = await tx.user.findUnique({
      where: { id: userId },
      select: {
        id: true,
        role: true,
        daily_scan_count: true,
        last_scan_date: true,
      },
    });
    if (!user) return null;

    const lastScanYmd = formatDbDateToYmd(user.last_scan_date);
    const nextCount = lastScanYmd === todayWib ? Number(user.daily_scan_count || 0) + 1 : 1;

    return tx.user.update({
      where: { id: userId },
      data: {
        daily_scan_count: nextCount,
        last_scan_date: todayDbDate,
      },
      select: {
        id: true,
        role: true,
        daily_scan_count: true,
        last_scan_date: true,
      },
    });
  });
}

/**
 * Middleware pemeriksaan kuota harian WIB & batas maksimal 1 sesi scan aktif (FR-AUTH-03).
 * Wajib dipasang setelah requireAuth.
 */
export async function requireScanQuota(req, res, next) {
  try {
    if (!req.user) {
      return sendError(res, {
        status: 401,
        message: 'Sesi login diperlukan.',
        error: 'UNAUTHORIZED',
      });
    }

    const activeSession = await findActiveScanSessionForUser(req.user.id);
    if (activeSession) {
      return sendError(res, {
        status: 409,
        message:
          'Kamu masih memiliki sesi audit yang sedang berjalan. Selesaikan atau batalkan sesi aktif terlebih dahulu.',
        error: 'ACTIVE_SCAN_EXISTS',
        data: { activeSession },
      });
    }

    const quota = getUserQuotaStatus(req.user);

    // Sinkronisasi reset harian di database jika tanggal WIB telah berganti
    if (quota.used === 0 && Number(req.user.daily_scan_count || 0) > 0) {
      await prisma.user.update({
        where: { id: req.user.id },
        data: {
          daily_scan_count: 0,
          last_scan_date: getTodayWibDbDate(),
        },
      });
    }

    if (!quota.unlimited && quota.remaining <= 0) {
      return sendError(res, {
        status: 429,
        message: `Kuota audit hari ini habis (${MAX_DAILY_SCANS} dari ${MAX_DAILY_SCANS}). Kuota kembali penuh pukul 00:00 WIB.`,
        error: 'DAILY_QUOTA_EXCEEDED',
        data: { quota },
      });
    }

    req.quota = quota;
    return next();
  } catch (err) {
    return next(err);
  }
}
