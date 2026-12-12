import nodemailer from 'nodemailer';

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

export async function sendMailSafe({ to, subject, text, html }) {
  const transporter = getMailer();
  const from = process.env.SMTP_FROM || 'VibeSec <no-reply@vibesec.id>';

  if (!transporter) {
    console.log('\n[VibeSec Mailer — DEV CONSOLE FALLBACK]');
    console.log(`To      : ${to}`);
    console.log(`Subject : ${subject}`);
    console.log(`Text    : ${text}\n`);
    return { delivered: false, mode: 'console' };
  }

  const info = await transporter.sendMail({ from, to, subject, text, html });
  return { delivered: true, mode: 'smtp', messageId: info.messageId };
}
