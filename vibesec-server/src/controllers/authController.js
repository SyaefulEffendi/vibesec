import { prisma } from '../config/prisma.js';
import { sendMailSafe } from '../config/mailer.js';
import { checkEmailOtpRateLimit } from '../middlewares/otpRateLimiter.js';
import { sendError, sendSuccess } from '../utils/apiResponse.js';
import { buildRegisterOtpEmail } from '../utils/emailTemplates.js';
import {
  generateOtpCode,
  hashOtpCode,
  OTP_COOLDOWN_SECONDS,
  OTP_TTL_MINUTES,
  OTP_TTL_MS,
  parseDeviceLabel,
} from '../utils/otpUtils.js';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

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

    return sendSuccess(res, {
      status: 200,
      message: `Kode verifikasi 6 digit telah dikirim ke ${email}. Berlaku ${OTP_TTL_MINUTES} menit.`,
      data: {
        email,
        expiresInSeconds: OTP_TTL_MINUTES * 60,
        cooldownSeconds: OTP_COOLDOWN_SECONDS,
        expiresAt: expiresAt.toISOString(),
        deliveryMode: mailResult.mode,
      },
    });
  } catch (err) {
    return next(err);
  }
}
