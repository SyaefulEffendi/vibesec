import { escapeHtml, formatWibDateTime, formatWibTime, OTP_TTL_MINUTES } from './otpUtils.js';

/**
 * Template Email OTP persis mengikuti Figma Frame 11 — Email OTP (template):
 * - Kode 6 digit ditaruh di subjek supaya terbaca dari notifikasi HP
 * - Lebar maksimal 600px, CSS inline, tanpa font eksternal (fallback Arial)
 * - Menyediakan versi HTML dan plain-text untuk klien email lama
 */
export function buildRegisterOtpEmail({
  fullName,
  email,
  otpCode,
  requestedAt = new Date(),
  expiresAt = new Date(Date.now() + OTP_TTL_MINUTES * 60 * 1000),
  deviceLabel = 'Browser di perangkatmu',
}) {
  const digits = String(otpCode).split('');
  const firstName = String(fullName || 'Pengguna').trim().split(/\s+/)[0] || 'Pengguna';
  const safeFirstName = escapeHtml(firstName);
  const safeEmail = escapeHtml(email);
  const safeDevice = escapeHtml(deviceLabel);
  const expiresLabel = formatWibTime(expiresAt);
  const requestedLabel = formatWibDateTime(requestedAt);

  const subject = `${otpCode} adalah kode verifikasi VibeSec kamu`;

  const digitCells = digits
    .map(
      (digit) => `
      <td align="center" style="padding:0 5px;">
        <div style="width:52px;height:64px;line-height:64px;background-color:#B9FF66;border:2px solid #191A23;border-radius:10px;font-family:'Courier New',Consolas,monospace;font-size:30px;font-weight:700;color:#191A23;text-align:center;">
          ${escapeHtml(digit)}
        </div>
      </td>`
    )
    .join('');

  const html = `<!doctype html>
<html lang="id">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>${escapeHtml(subject)}</title>
  </head>
  <body style="margin:0;padding:24px 12px;background-color:#F3F3F6;font-family:Arial,Helvetica,sans-serif;color:#191A23;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
      <tr>
        <td align="center">
          <table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" style="width:100%;max-width:600px;background-color:#FFFFFF;border:2px solid #191A23;">
            <!-- Header -->
            <tr>
              <td style="padding:24px 36px;border-bottom:2px solid #191A23;">
                <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                  <tr>
                    <td align="left" valign="middle">
                      <table role="presentation" cellpadding="0" cellspacing="0" border="0">
                        <tr>
                          <td style="width:32px;height:32px;background-color:#191A23;border-radius:8px;text-align:center;vertical-align:middle;font-family:Arial,Helvetica,sans-serif;font-weight:700;font-size:16px;color:#FFFFFF;">
                            V<span style="color:#6C5CE7;">_</span>
                          </td>
                          <td style="padding-left:10px;font-family:Arial,Helvetica,sans-serif;font-size:20px;font-weight:700;letter-spacing:-0.4px;color:#191A23;">
                            vibe<span style="color:#6C5CE7;">sec</span>
                          </td>
                        </tr>
                      </table>
                    </td>
                    <td align="right" valign="middle" style="font-size:12px;color:#5C5E6B;">
                      Verifikasi email
                    </td>
                  </tr>
                </table>
              </td>
            </tr>

            <!-- Body -->
            <tr>
              <td style="padding:32px 36px;">
                <h1 style="margin:0 0 16px 0;font-size:25px;line-height:1.25;letter-spacing:-0.4px;color:#191A23;font-weight:700;">
                  Halo ${safeFirstName}, ini kode verifikasimu
                </h1>
                <p style="margin:0 0 22px 0;font-size:15px;line-height:1.6;color:#2E2F3A;">
                  Masukkan kode berikut di halaman pendaftaran VibeSec untuk mengaktifkan akun dengan email <strong>${safeEmail}</strong>.
                </p>

                <!-- OTP Box -->
                <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#F6F6F8;border-radius:16px;margin-bottom:20px;">
                  <tr>
                    <td align="center" style="padding:24px 12px 12px 12px;">
                      <table role="presentation" cellpadding="0" cellspacing="0" border="0">
                        <tr>
                          ${digitCells}
                        </tr>
                      </table>
                    </td>
                  </tr>
                  <tr>
                    <td align="center" style="padding:4px 16px 22px 16px;font-size:13px;font-weight:600;color:#5C5E6B;">
                      Berlaku ${OTP_TTL_MINUTES} menit, sampai pukul ${escapeHtml(expiresLabel)}
                    </td>
                  </tr>
                </table>

                <!-- Security Warning -->
                <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1.5px solid #191A23;border-radius:12px;margin-bottom:18px;">
                  <tr>
                    <td style="padding:14px 16px;font-size:13px;line-height:1.55;color:#191A23;">
                      <strong>Keamanan Akun:</strong> Jangan bagikan kode ini ke siapa pun, termasuk orang yang mengaku dari VibeSec. Kami tidak pernah meminta kode lewat chat atau telepon.
                    </td>
                  </tr>
                </table>

                <p style="margin:0 0 14px 0;font-size:13px;line-height:1.55;color:#5C5E6B;">
                  Bukan kamu yang mendaftar? Abaikan email ini. Akun tidak akan dibuat tanpa kode di atas.
                </p>
                <p style="margin:0;font-size:12px;line-height:1.5;color:#9A9CA8;">
                  Diminta dari ${safeDevice} pada ${escapeHtml(requestedLabel)}.
                </p>
              </td>
            </tr>

            <!-- Footer -->
            <tr>
              <td style="padding:20px 36px;background-color:#F6F6F8;border-top:2px solid #191A23;">
                <p style="margin:0 0 4px 0;font-size:13px;font-weight:700;color:#191A23;">VibeSec</p>
                <p style="margin:0;font-size:11px;line-height:1.5;color:#5C5E6B;">
                  Audit keamanan untuk aplikasi yang berjalan di localhost. Email ini dikirim otomatis, jangan dibalas.
                </p>
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>`;

  const text = [
    `Halo ${firstName}, ini kode verifikasimu`,
    '',
    `Masukkan kode berikut di halaman pendaftaran VibeSec untuk mengaktifkan akun dengan email ${email}:`,
    '',
    `Kode OTP: ${otpCode}`,
    `Berlaku ${OTP_TTL_MINUTES} menit, sampai pukul ${expiresLabel}.`,
    '',
    'Jangan bagikan kode ini ke siapa pun, termasuk orang yang mengaku dari VibeSec. Kami tidak pernah meminta kode lewat chat atau telepon.',
    '',
    'Bukan kamu yang mendaftar? Abaikan email ini. Akun tidak akan dibuat tanpa kode di atas.',
    `Diminta dari ${deviceLabel} pada ${requestedLabel}.`,
    '',
    '---',
    'VibeSec — Audit keamanan untuk aplikasi yang berjalan di localhost. Email ini dikirim otomatis, jangan dibalas.',
  ].join('\n');

  return { subject, html, text };
}
