import rateLimit from 'express-rate-limit';
import { prisma } from '../config/prisma.js';
import {
  OTP_COOLDOWN_MS,
  OTP_MAX_REQUESTS_PER_WINDOW,
  OTP_WINDOW_MS,
} from '../utils/otpUtils.js';

/**
 * Proteksi lapisan HTTP berbasis IP menggunakan express-rate-limit (FR-AUTH-02).
 * Batas per-email (maks 3x/15 menit & jeda 60 detik) ditegakkan secara persisten
 * melalui checkEmailOtpRateLimit() pada tabel otp_verifications.
 */
export const otpIpRateLimiter = rateLimit({
  windowMs: OTP_WINDOW_MS,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, res) => {
    return res.status(429).json({
      success: false,
      message: 'Terlalu banyak permintaan kode OTP dari jaringan ini. Coba lagi dalam 15 menit.',
      data: { retryAfterSeconds: Math.ceil(OTP_WINDOW_MS / 1000) },
      error: 'OTP_IP_RATE_LIMITED',
    });
  },
});

/**
 * Proteksi brute-force pada endpoint login (OWASP A07 pada sistem VibeSec sendiri).
 */
export const loginIpRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, res) => {
    return res.status(429).json({
      success: false,
      message: 'Terlalu banyak percobaan login gagal. Coba lagi dalam 15 menit.',
      data: { retryAfterSeconds: 900 },
      error: 'LOGIN_RATE_LIMITED',
    });
  },
});

/**
 * Cek anti-spam OTP per email + purpose di database (FR-AUTH-02):
 * 1. Cooldown minimal 60 detik antar-permintaan
 * 2. Maksimal 3 permintaan dalam 15 menit terakhir
 */
export async function checkEmailOtpRateLimit(email, purpose = 'REGISTER') {
  const normalizedEmail = String(email || '').trim().toLowerCase();
  const windowStart = new Date(Date.now() - OTP_WINDOW_MS);

  const recentOtps = await prisma.otpVerification.findMany({
    where: {
      email: normalizedEmail,
      purpose,
      created_at: { gte: windowStart },
    },
    orderBy: { created_at: 'desc' },
    select: { created_at: true },
  });

  if (recentOtps.length === 0) {
    return { allowed: true };
  }

  const latestCreatedAt = recentOtps[0].created_at.getTime();
  const elapsedMs = Date.now() - latestCreatedAt;

  if (elapsedMs < OTP_COOLDOWN_MS) {
    const retryAfterSeconds = Math.max(1, Math.ceil((OTP_COOLDOWN_MS - elapsedMs) / 1000));
    return {
      allowed: false,
      status: 429,
      error: 'OTP_COOLDOWN',
      retryAfterSeconds,
      message: `Tunggu ${retryAfterSeconds} detik sebelum meminta kode OTP baru.`,
    };
  }

  if (recentOtps.length >= OTP_MAX_REQUESTS_PER_WINDOW) {
    const oldestInWindow = recentOtps[recentOtps.length - 1].created_at.getTime();
    const retryAfterSeconds = Math.max(
      1,
      Math.ceil((oldestInWindow + OTP_WINDOW_MS - Date.now()) / 1000)
    );
    return {
      allowed: false,
      status: 429,
      error: 'OTP_RATE_LIMITED',
      retryAfterSeconds,
      message:
        'Batas maksimal 3 permintaan kode OTP per 15 menit tercapai. Silakan coba beberapa menit lagi.',
    };
  }

  return { allowed: true };
}
