import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import nodemailer from 'nodemailer';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEV_PREVIEW_DIR = path.resolve(__dirname, '../../logs');
const DEV_PREVIEW_FILE = path.join(DEV_PREVIEW_DIR, 'last-email-preview.html');

let cachedTransporter = null;

export function isSmtpConfigured() {
  return Boolean(
    process.env.SMTP_HOST &&
      process.env.SMTP_USER &&
      process.env.SMTP_PASS
  );
}

export function getMailer() {
  if (!isSmtpConfigured()) return null;
  if (!cachedTransporter) {
    cachedTransporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 587),
      secure: process.env.SMTP_SECURE === 'true',
      auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS,
      },
    });
  }
  return cachedTransporter;
}

/**
 * Mengirim email melalui Nodemailer SMTP.
 * Sesuai Figma 11 (Catatan implementasi #5): kode OTP TIDAK PERNAH dicetak di log server.
 * Saat NODE_ENV !== 'production' dan SMTP belum dikonfigurasi, pratinjau HTML ditulis ke
 * vibesec-server/logs/last-email-preview.html (di-ignore Git) untuk pengujian lokal.
 */
export async function sendMailSafe({ to, subject, text, html }) {
  const transporter = getMailer();
  const from = process.env.SMTP_FROM || 'VibeSec <no-reply@vibesec.id>';

  if (!transporter) {
    if (process.env.NODE_ENV === 'production') {
      const err = new Error('Konfigurasi SMTP belum diatur pada server produksi.');
      err.status = 503;
      err.publicMessage = 'Layanan pengiriman email sedang tidak tersedia.';
      throw err;
    }

    await fs.mkdir(DEV_PREVIEW_DIR, { recursive: true });
    await fs.writeFile(DEV_PREVIEW_FILE, html || text || '', 'utf8');
    console.log(
      `[VibeSec Mailer] Mode dev (SMTP belum diisi): pratinjau email untuk ${to} disimpan di vibesec-server/logs/last-email-preview.html (kode OTP tidak dicetak di log).`
    );
    return { delivered: false, mode: 'dev-preview-file' };
  }

  const info = await transporter.sendMail({ from, to, subject, text, html });
  return { delivered: true, mode: 'smtp', messageId: info.messageId };
}
