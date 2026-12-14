import bcrypt from 'bcryptjs';
import { prisma } from '../config/prisma.js';
import { sendMailSafe } from '../config/mailer.js';
import { signAuthToken } from '../middlewares/authMiddleware.js';
import { checkEmailOtpRateLimit } from '../middlewares/otpRateLimiter.js';
import {
  findActiveScanSessionForUser,
  getUserQuotaStatus,
} from '../middlewares/quotaMiddleware.js';
import { sendError, sendSuccess } from '../utils/apiResponse.js';
import { buildRegisterOtpEmail } from '../utils/emailTemplates.js';
import {
  generateOtpCode,
  generateVerifiedToken,
  hashOtpCode,
  OTP_COOLDOWN_SECONDS,
  OTP_MAX_ATTEMPTS,
  OTP_MAX_REQUESTS_PER_WINDOW,
  OTP_TTL_MINUTES,
  OTP_TTL_MS,
  OTP_WINDOW_MS,
  parseDeviceLabel,
  verifyOtpHash,
} from '../utils/otpUtils.js';
import { validatePasswordStrength } from '../utils/passwordUtils.js';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const OTP_CODE_REGEX = /^\d{6}$/;
const VERIFIED_TOKEN_TTL_MS = 15 * 60 * 1000; // 15 menit untuk menyelesaikan langkah Buat Password
const BCRYPT_SALT_ROUNDS = 12;

export function formatSafeUser(user) {
  return {
    id: user.id,
    fullName: user.full_name,
    email: user.email,
    role: user.role,
    isVerified: user.is_verified,
    createdAt: user.created_at,
  };
}

/**
 * POST /api/auth/register/request-otp (FR-AUTH-01 & FR-AUTH-02, Figma 08 & 11)
 * Langkah 1 registrasi: validasi nama, email, persetujuan etika localhost,
 * cek anti-spam OTP, simpan hash OTP ke MySQL, dan kirim email HTML + plain-text.
 */
export async function requestRegisterOtp(req, res, next) {
  try {
    const rawFullName = req.body?.fullName ?? req.body?.full_name ?? '';
    const rawEmail = req.body?.email ?? '';
    const agreedLocalOnly = req.body?.agreedLocalOnly ?? req.body?.agreed_local_only;

    const fullName = String(rawFullName).trim();
    const email = String(rawEmail).trim().toLowerCase();

    if (fullName.length < 2 || fullName.length > 100) {
      return sendError(res, {
        status: 400,
        message: 'Nama lengkap wajib diisi (minimal 2 dan maksimal 100 karakter).',
        error: 'VALIDATION_ERROR',
      });
    }

    if (!EMAIL_REGEX.test(email) || email.length > 150) {
      return sendError(res, {
        status: 400,
        message: 'Format alamat email tidak valid.',
        error: 'VALIDATION_ERROR',
      });
    }

    if (agreedLocalOnly !== true) {
      return sendError(res, {
        status: 400,
        message:
          'Kamu wajib menyetujui pernyataan etika bahwa pengujian hanya dilakukan pada aplikasi lokal milikmu sendiri.',
        error: 'ETHICAL_CONSENT_REQUIRED',
      });
    }

    const existingUser = await prisma.user.findUnique({
      where: { email },
      select: { id: true },
    });

    if (existingUser) {
      return sendError(res, {
        status: 409,
        message: 'Alamat email ini sudah terdaftar. Silakan masuk menggunakan akunmu.',
        error: 'EMAIL_ALREADY_REGISTERED',
      });
    }

    const rateCheck = await checkEmailOtpRateLimit(email, 'REGISTER');
    if (!rateCheck.allowed) {
      return sendError(res, {
        status: rateCheck.status,
        message: rateCheck.message,
        error: rateCheck.error,
        data: { retryAfterSeconds: rateCheck.retryAfterSeconds },
      });
    }

    const now = new Date();
    const expiresAt = new Date(now.getTime() + OTP_TTL_MS);
    const otpCode = generateOtpCode();
    const otpHash = hashOtpCode(otpCode, email, 'REGISTER');

    // Nonaktifkan OTP registrasi sebelumnya yang belum dipakai agar hanya kode terbaru yang valid
    await prisma.otpVerification.updateMany({
      where: {
        email,
        purpose: 'REGISTER',
        is_used: false,
      },
      data: { is_used: true },
    });

    const createdOtp = await prisma.otpVerification.create({
      data: {
        email,
        purpose: 'REGISTER',
        otp_hash: otpHash,
        pending_full_name: fullName,
        is_used: false,
        attempt_count: 0,
        expires_at: expiresAt,
      },
      select: { id: true },
    });

    const deviceLabel = parseDeviceLabel(req.headers['user-agent']);
    const mailPayload = buildRegisterOtpEmail({
      fullName,
      email,
      otpCode,
      requestedAt: now,
      expiresAt,
      deviceLabel,
    });

    let mailResult;
    try {
      mailResult = await sendMailSafe({
        to: email,
        subject: mailPayload.subject,
        text: mailPayload.text,
        html: mailPayload.html,
      });
    } catch (mailErr) {
      // Hapus catatan OTP jika pengiriman SMTP gagal agar tidak memicu cooldown yang tidak adil
      await prisma.otpVerification.delete({ where: { id: createdOtp.id } }).catch(() => {});
      throw mailErr;
    }

    const requestsUsedInWindow = await prisma.otpVerification.count({
      where: {
        email,
        purpose: 'REGISTER',
        created_at: { gte: new Date(Date.now() - OTP_WINDOW_MS) },
      },
    });

    return sendSuccess(res, {
      status: 200,
      message: `Kode verifikasi 6 digit telah dikirim ke ${email}. Berlaku ${OTP_TTL_MINUTES} menit.`,
      data: {
        email,
        expiresInSeconds: OTP_TTL_MINUTES * 60,
        cooldownSeconds: OTP_COOLDOWN_SECONDS,
        expiresAt: expiresAt.toISOString(),
        requestsUsedInWindow,
        maxRequestsPerWindow: OTP_MAX_REQUESTS_PER_WINDOW,
        deliveryMode: mailResult.mode,
      },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * POST /api/auth/register/verify-otp (FR-AUTH-01 & FR-AUTH-02, Figma 09 & 09b)
 * Langkah 2 registrasi: verifikasi kode OTP 6 digit, hitung mundur sisa percobaan
 * (maks 5 kesalahan), dan terbitkan verifiedToken sekali pakai untuk Langkah 3.
 */
export async function verifyRegisterOtp(req, res, next) {
  try {
    const rawEmail = req.body?.email ?? '';
    const rawOtpCode = req.body?.otpCode ?? req.body?.otp_code ?? req.body?.code ?? '';

    const email = String(rawEmail).trim().toLowerCase();
    const otpCode = String(rawOtpCode).trim();

    if (!EMAIL_REGEX.test(email)) {
      return sendError(res, {
        status: 400,
        message: 'Format alamat email tidak valid.',
        error: 'VALIDATION_ERROR',
      });
    }

    if (!OTP_CODE_REGEX.test(otpCode)) {
      return sendError(res, {
        status: 400,
        message: 'Kode verifikasi harus terdiri dari tepat 6 digit angka.',
        error: 'VALIDATION_ERROR',
      });
    }

    const otpRow = await prisma.otpVerification.findFirst({
      where: {
        email,
        purpose: 'REGISTER',
        verified_token: null,
      },
      orderBy: { created_at: 'desc' },
    });

    if (!otpRow) {
      return sendError(res, {
        status: 400,
        message: 'Belum ada kode verifikasi aktif untuk email ini. Silakan minta kode baru.',
        error: 'OTP_NOT_FOUND',
      });
    }

    if (otpRow.attempt_count >= OTP_MAX_ATTEMPTS) {
      return sendError(res, {
        status: 429,
        message:
          'Kode ini dibatalkan. Kamu salah memasukkan kode 5 kali. Minta kode baru untuk mencoba lagi.',
        error: 'OTP_MAX_ATTEMPTS',
        data: {
          attemptCount: otpRow.attempt_count,
          maxAttempts: OTP_MAX_ATTEMPTS,
          remainingAttempts: 0,
        },
      });
    }

    if (otpRow.is_used) {
      return sendError(res, {
        status: 400,
        message: 'Kode verifikasi ini sudah tidak berlaku. Silakan minta kode baru.',
        error: 'OTP_ALREADY_USED',
      });
    }

    if (otpRow.expires_at.getTime() < Date.now()) {
      await prisma.otpVerification.update({
        where: { id: otpRow.id },
        data: { is_used: true },
      });
      return sendError(res, {
        status: 400,
        message:
          'Kode sudah lewat 5 menit. Minta kode baru. Kode lama otomatis tidak bisa dipakai lagi.',
        error: 'OTP_EXPIRED',
      });
    }

    const isMatch = verifyOtpHash(otpCode, email, 'REGISTER', otpRow.otp_hash);
    if (!isMatch) {
      const nextAttempts = otpRow.attempt_count + 1;
      const lockedOut = nextAttempts >= OTP_MAX_ATTEMPTS;

      await prisma.otpVerification.update({
        where: { id: otpRow.id },
        data: {
          attempt_count: nextAttempts,
          ...(lockedOut ? { is_used: true } : {}),
        },
      });

      const remainingAttempts = Math.max(0, OTP_MAX_ATTEMPTS - nextAttempts);

      if (lockedOut) {
        return sendError(res, {
          status: 429,
          message:
            'Kode ini dibatalkan. Kamu salah memasukkan kode 5 kali. Minta kode baru untuk mencoba lagi.',
          error: 'OTP_MAX_ATTEMPTS',
          data: {
            attemptCount: nextAttempts,
            maxAttempts: OTP_MAX_ATTEMPTS,
            remainingAttempts: 0,
          },
        });
      }

      return sendError(res, {
        status: 400,
        message: `Kode tidak cocok. Periksa lagi email terbaru. Sisa ${remainingAttempts} percobaan sebelum kode dibatalkan.`,
        error: 'OTP_INVALID',
        data: {
          attemptCount: nextAttempts,
          maxAttempts: OTP_MAX_ATTEMPTS,
          remainingAttempts,
        },
      });
    }

    const verifiedToken = generateVerifiedToken();
    const verifiedExpiresAt = new Date(Date.now() + VERIFIED_TOKEN_TTL_MS);

    await prisma.otpVerification.update({
      where: { id: otpRow.id },
      data: {
        is_used: true,
        verified_token: verifiedToken,
        expires_at: verifiedExpiresAt,
      },
    });

    return sendSuccess(res, {
      status: 200,
      message: 'Email berhasil diverifikasi. Lanjutkan dengan membuat password akunmu.',
      data: {
        email,
        fullName: otpRow.pending_full_name,
        verifiedToken,
        verifiedExpiresAt: verifiedExpiresAt.toISOString(),
      },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * POST /api/auth/register/complete (FR-AUTH-01, Figma 10 — Buat Password)
 * Langkah 3 registrasi: validasi verifiedToken & kekuatan password, simpan user
 * baru dengan bcrypt hash ke tabel users, lalu otomatis login (terbitkan JWT).
 */
export async function completeRegister(req, res, next) {
  try {
    const rawEmail = req.body?.email ?? '';
    const rawToken = req.body?.verifiedToken ?? req.body?.verified_token ?? '';
    const password = req.body?.password;
    const confirmPassword = req.body?.confirmPassword ?? req.body?.confirm_password;

    const email = String(rawEmail).trim().toLowerCase();
    const verifiedToken = String(rawToken).trim();

    if (!EMAIL_REGEX.test(email) || !/^[0-9a-f]{64}$/.test(verifiedToken)) {
      return sendError(res, {
        status: 400,
        message: 'Token verifikasi email tidak valid. Silakan ulangi verifikasi OTP.',
        error: 'VERIFIED_TOKEN_INVALID',
      });
    }

    const strength = validatePasswordStrength(password);
    if (!strength.valid) {
      return sendError(res, {
        status: 400,
        message: strength.message,
        error: 'WEAK_PASSWORD',
        data: { checks: strength.checks, strength: strength.strength },
      });
    }

    if (confirmPassword !== undefined && password !== confirmPassword) {
      return sendError(res, {
        status: 400,
        message: 'Konfirmasi password tidak cocok dengan password yang dimasukkan.',
        error: 'PASSWORD_MISMATCH',
      });
    }

    const otpRow = await prisma.otpVerification.findFirst({
      where: {
        email,
        purpose: 'REGISTER',
        verified_token: verifiedToken,
      },
    });

    if (!otpRow || otpRow.expires_at.getTime() < Date.now()) {
      return sendError(res, {
        status: 400,
        message:
          'Sesi verifikasi email tidak ditemukan atau sudah kedaluwarsa. Silakan minta kode OTP baru.',
        error: 'VERIFIED_TOKEN_EXPIRED',
      });
    }

    const existingUser = await prisma.user.findUnique({
      where: { email },
      select: { id: true },
    });
    if (existingUser) {
      return sendError(res, {
        status: 409,
        message: 'Akun dengan email ini sudah terdaftar. Silakan masuk.',
        error: 'EMAIL_ALREADY_REGISTERED',
      });
    }

    const passwordHash = await bcrypt.hash(password, BCRYPT_SALT_ROUNDS);

    const newUser = await prisma.$transaction(async (tx) => {
      // Hanguskan verified_token agar tidak bisa dipakai ulang (single-use)
      const consumed = await tx.otpVerification.updateMany({
        where: { id: otpRow.id, verified_token: verifiedToken },
        data: { verified_token: null },
      });

      if (consumed.count === 0) {
        const replayErr = new Error('Token verifikasi sudah digunakan.');
        replayErr.status = 400;
        replayErr.publicMessage = 'Token verifikasi sudah pernah digunakan.';
        throw replayErr;
      }

      return tx.user.create({
        data: {
          full_name: otpRow.pending_full_name || 'Pengguna VibeSec',
          email,
          password_hash: passwordHash,
          role: 'USER',
          is_verified: true,
          token_version: 0,
          daily_scan_count: 0,
        },
        select: {
          id: true,
          full_name: true,
          email: true,
          role: true,
          is_verified: true,
          token_version: true,
          daily_scan_count: true,
          last_scan_date: true,
          created_at: true,
        },
      });
    });

    const expiresIn = '7d';
    const token = signAuthToken(newUser, { expiresIn });
    const quota = getUserQuotaStatus(newUser);

    return sendSuccess(res, {
      status: 201,
      message: 'Akun VibeSec berhasil diaktifkan! Kamu mendapat 5 kuota audit DAST hari ini.',
      data: {
        token,
        expiresIn,
        user: formatSafeUser(newUser),
        quota,
      },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * POST /api/auth/login (Figma 07 — Login)
 * Autentikasi email + password bcrypt, mendukung opsi "Tetap masuk selama 7 hari".
 */
export async function login(req, res, next) {
  try {
    const rawEmail = req.body?.email ?? '';
    const password = req.body?.password;
    const rememberMe = req.body?.rememberMe ?? req.body?.remember_me ?? true;

    const email = String(rawEmail).trim().toLowerCase();

    if (!EMAIL_REGEX.test(email) || typeof password !== 'string' || !password) {
      return sendError(res, {
        status: 400,
        message: 'Email dan password wajib diisi.',
        error: 'VALIDATION_ERROR',
      });
    }

    const user = await prisma.user.findUnique({
      where: { email },
      select: {
        id: true,
        full_name: true,
        email: true,
        password_hash: true,
        role: true,
        is_verified: true,
        token_version: true,
        daily_scan_count: true,
        last_scan_date: true,
        created_at: true,
      },
    });

    if (!user) {
      return sendError(res, {
        status: 401,
        message: 'Email atau password salah.',
        error: 'INVALID_CREDENTIALS',
      });
    }

    const passwordValid = await bcrypt.compare(password, user.password_hash);
    if (!passwordValid) {
      return sendError(res, {
        status: 401,
        message: 'Email atau password salah.',
        error: 'INVALID_CREDENTIALS',
      });
    }

    if (!user.is_verified) {
      return sendError(res, {
        status: 403,
        message: 'Akun belum terverifikasi. Silakan selesaikan verifikasi email terlebih dahulu.',
        error: 'EMAIL_NOT_VERIFIED',
      });
    }

    const expiresIn = rememberMe === false ? '1d' : '7d';
    const token = signAuthToken(user, { expiresIn });
    const quota = getUserQuotaStatus(user);
    const activeScanSession = await findActiveScanSessionForUser(user.id);

    return sendSuccess(res, {
      status: 200,
      message: `Selamat datang kembali, ${user.full_name.split(/\s+/)[0]}!`,
      data: {
        token,
        expiresIn,
        user: formatSafeUser(user),
        quota,
        activeScanSession,
      },
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * GET /api/auth/me (Protected by requireAuth)
 * Mengembalikan profil pengguna aktif, sisa kuota harian WIB, dan sesi scan aktif (jika ada).
 */
export async function getMe(req, res, next) {
  try {
    const quota = getUserQuotaStatus(req.user);
    const activeScanSession = await findActiveScanSessionForUser(req.user.id);

    return sendSuccess(res, {
      status: 200,
      message: 'Profil pengguna berhasil diambil.',
      data: {
        user: formatSafeUser(req.user),
        quota,
        activeScanSession,
      },
    });
  } catch (err) {
    return next(err);
  }
}
