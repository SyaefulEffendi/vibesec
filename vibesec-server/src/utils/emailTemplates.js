import { escapeHtml, formatWibDateTime, formatWibTime, OTP_TTL_MINUTES } from './otpUtils.js';

function renderBrandHeader(rightLabel = '') {
  return `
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
                    ${
                      rightLabel
                        ? `<td align="right" valign="middle" style="font-size:12px;color:#5C5E6B;">${escapeHtml(rightLabel)}</td>`
                        : ''
                    }
                  </tr>
                </table>
              </td>
            </tr>`;
}

function renderOtpBoxes(otpCode) {
  return String(otpCode)
    .split('')
    .map(
      (digit) => `
      <td align="center" style="padding:0 5px;">
        <div style="width:52px;height:64px;line-height:64px;background-color:#B9FF66;border:2px solid #191A23;border-radius:10px;font-family:'Courier New',Consolas,monospace;font-size:30px;font-weight:700;color:#191A23;text-align:center;">
          ${escapeHtml(digit)}
        </div>
      </td>`
    )
    .join('');
}

function wrapEmailDocument({ subject, bodyRows }) {
  return `<!doctype html>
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
            ${bodyRows}
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>`;
}

/**
 * Template Email OTP Registrasi persis mengikuti Figma Frame 11 — Email OTP (template).
 */
export function buildRegisterOtpEmail({
  fullName,
  email,
  otpCode,
  requestedAt = new Date(),
  expiresAt = new Date(Date.now() + OTP_TTL_MINUTES * 60 * 1000),
  deviceLabel = 'Browser di perangkatmu',
}) {
  const firstName = String(fullName || 'Pengguna').trim().split(/\s+/)[0] || 'Pengguna';
  const safeFirstName = escapeHtml(firstName);
  const safeEmail = escapeHtml(email);
  const safeDevice = escapeHtml(deviceLabel);
  const expiresLabel = formatWibTime(expiresAt);
  const requestedLabel = formatWibDateTime(requestedAt);

  const subject = `${otpCode} adalah kode verifikasi VibeSec kamu`;

  const html = wrapEmailDocument({
    subject,
    bodyRows: `
      ${renderBrandHeader('Verifikasi email')}
      <tr>
        <td style="padding:32px 36px;">
          <h1 style="margin:0 0 16px 0;font-size:25px;line-height:1.25;letter-spacing:-0.4px;color:#191A23;font-weight:700;">
            Halo ${safeFirstName}, ini kode verifikasimu
          </h1>
          <p style="margin:0 0 22px 0;font-size:15px;line-height:1.6;color:#2E2F3A;">
            Masukkan kode berikut di halaman pendaftaran VibeSec untuk mengaktifkan akun dengan email <strong>${safeEmail}</strong>.
          </p>

          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#F6F6F8;border-radius:16px;margin-bottom:20px;">
            <tr>
              <td align="center" style="padding:24px 12px 12px 12px;">
                <table role="presentation" cellpadding="0" cellspacing="0" border="0">
                  <tr>${renderOtpBoxes(otpCode)}</tr>
                </table>
              </td>
            </tr>
            <tr>
              <td align="center" style="padding:4px 16px 22px 16px;font-size:13px;font-weight:600;color:#5C5E6B;">
                Berlaku ${OTP_TTL_MINUTES} menit, sampai pukul ${escapeHtml(expiresLabel)}
              </td>
            </tr>
          </table>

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
      <tr>
        <td style="padding:20px 36px;background-color:#F6F6F8;border-top:2px solid #191A23;">
          <p style="margin:0 0 4px 0;font-size:13px;font-weight:700;color:#191A23;">VibeSec</p>
          <p style="margin:0;font-size:11px;line-height:1.5;color:#5C5E6B;">
            Audit keamanan untuk aplikasi yang berjalan di localhost. Email ini dikirim otomatis, jangan dibalas.
          </p>
        </td>
      </tr>`,
  });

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

/**
 * Template Email Kode Reset Password persis mengikuti Figma Frame 22b (Email kode reset).
 * Subjek memuat kode 6 digit dan TANPA tautan login/reset demi keamanan.
 */
export function buildResetOtpEmail({
  email,
  otpCode,
  requestedAt = new Date(),
  expiresAt = new Date(Date.now() + OTP_TTL_MINUTES * 60 * 1000),
  deviceLabel = 'Browser di perangkatmu',
}) {
  const safeEmail = escapeHtml(email);
  const safeDevice = escapeHtml(deviceLabel);
  const expiresLabel = formatWibTime(expiresAt);
  const requestedLabel = formatWibDateTime(requestedAt);

  const subject = `Kode reset password VibeSec: ${otpCode}`;

  const html = wrapEmailDocument({
    subject,
    bodyRows: `
      ${renderBrandHeader('Reset password')}
      <tr>
        <td style="padding:32px 36px;">
          <h1 style="margin:0 0 14px 0;font-size:25px;line-height:1.25;letter-spacing:-0.4px;color:#191A23;font-weight:700;">
            Kode untuk membuat password baru
          </h1>
          <p style="margin:0 0 22px 0;font-size:15px;line-height:1.6;color:#2E2F3A;">
            Seseorang meminta reset password untuk akun <strong>${safeEmail}</strong>. Masukkan kode ini di halaman reset.
          </p>

          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#F6F6F8;border-radius:16px;margin-bottom:20px;">
            <tr>
              <td align="center" style="padding:24px 12px 12px 12px;">
                <table role="presentation" cellpadding="0" cellspacing="0" border="0">
                  <tr>${renderOtpBoxes(otpCode)}</tr>
                </table>
              </td>
            </tr>
            <tr>
              <td align="center" style="padding:4px 16px 22px 16px;font-size:13px;font-weight:600;color:#5C5E6B;">
                Berlaku ${OTP_TTL_MINUTES} menit, sampai pukul ${escapeHtml(expiresLabel)}
              </td>
            </tr>
          </table>

          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1.5px solid #191A23;border-radius:12px;margin-bottom:18px;">
            <tr>
              <td style="padding:14px 16px;font-size:13px;line-height:1.55;color:#191A23;">
                Kalau kamu tidak meminta reset, abaikan email ini. Password lamamu tetap berlaku dan tidak ada yang berubah.
              </td>
            </tr>
          </table>

          <p style="margin:0;font-size:12px;line-height:1.5;color:#9A9CA8;">
            Diminta dari ${safeDevice} pada ${escapeHtml(requestedLabel)}.
          </p>
        </td>
      </tr>
      <tr>
        <td style="padding:20px 36px;background-color:#F6F6F8;border-top:2px solid #191A23;">
          <p style="margin:0;font-size:12px;line-height:1.5;color:#5C5E6B;">
            Email otomatis dari VibeSec. Jangan dibalas.
          </p>
        </td>
      </tr>`,
  });

  const text = [
    'Kode untuk membuat password baru',
    '',
    `Seseorang meminta reset password untuk akun ${email}. Masukkan kode ini di halaman reset:`,
    '',
    `Kode Reset: ${otpCode}`,
    `Berlaku ${OTP_TTL_MINUTES} menit, sampai pukul ${expiresLabel}.`,
    '',
    'Kalau kamu tidak meminta reset, abaikan email ini. Password lamamu tetap berlaku dan tidak ada yang berubah.',
    `Diminta dari ${deviceLabel} pada ${requestedLabel}.`,
    '',
    '---',
    'Email otomatis dari VibeSec. Jangan dibalas.',
  ].join('\n');

  return { subject, html, text };
}

/**
 * Template Email Pemberitahuan Perubahan Password persis mengikuti Figma Frame 22b.
 * Dikirim setiap kali password berhasil diganti, tanpa tautan login.
 */
export function buildPasswordChangedEmail({
  email,
  changedAt = new Date(),
  deviceLabel = 'Browser di perangkatmu',
  revokedOtherSessions = true,
}) {
  const safeDevice = escapeHtml(deviceLabel);
  const changedAtLabel = formatWibDateTime(changedAt);
  const sessionNote = revokedOtherSessions
    ? 'Semua sesi perangkat lain dicabut'
    : 'Tidak dicabut';

  const subject = 'Password akun VibeSec kamu baru saja diganti';

  const html = wrapEmailDocument({
    subject,
    bodyRows: `
      ${renderBrandHeader('Pemberitahuan keamanan')}
      <tr>
        <td style="padding:32px 36px;">
          <h1 style="margin:0 0 14px 0;font-size:25px;line-height:1.25;letter-spacing:-0.4px;color:#191A23;font-weight:700;">
            Password akunmu baru saja diganti
          </h1>
          <p style="margin:0 0 22px 0;font-size:15px;line-height:1.6;color:#2E2F3A;">
            Kami mengirim email ini setiap kali password berubah supaya kamu tahu kalau ada aktivitas yang bukan dari kamu.
          </p>

          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1.5px solid #D9DAE0;border-radius:12px;margin-bottom:20px;border-collapse:separate;">
            <tr>
              <td style="padding:12px 16px;font-size:13px;color:#5C5E6B;border-bottom:1px solid #ECECF0;">Waktu</td>
              <td align="right" style="padding:12px 16px;font-size:13px;font-weight:700;color:#191A23;border-bottom:1px solid #ECECF0;">${escapeHtml(changedAtLabel)}</td>
            </tr>
            <tr>
              <td style="padding:12px 16px;font-size:13px;color:#5C5E6B;border-bottom:1px solid #ECECF0;">Perangkat</td>
              <td align="right" style="padding:12px 16px;font-size:13px;font-weight:700;color:#191A23;border-bottom:1px solid #ECECF0;">${safeDevice}</td>
            </tr>
            <tr>
              <td style="padding:12px 16px;font-size:13px;color:#5C5E6B;">Sesi lain dikeluarkan</td>
              <td align="right" style="padding:12px 16px;font-size:13px;font-weight:700;color:#191A23;">${escapeHtml(sessionNote)}</td>
            </tr>
          </table>

          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1.5px solid #191A23;border-radius:12px;margin-bottom:16px;">
            <tr>
              <td style="padding:14px 16px;font-size:13px;line-height:1.55;color:#191A23;">
                <strong style="color:#FE6B6B;">Perhatian:</strong> Bukan kamu? Buka <strong>vibesec.tifpsdku.com/lupa-password</strong> dari browser sendiri untuk mengganti password lagi, lalu hubungi admin.
              </td>
            </tr>
          </table>

          <p style="margin:0;font-size:12px;line-height:1.5;color:#9A9CA8;">
            Kami tidak pernah menyertakan link login di email pemberitahuan.
          </p>
        </td>
      </tr>
      <tr>
        <td style="padding:20px 36px;background-color:#F6F6F8;border-top:2px solid #191A23;">
          <p style="margin:0;font-size:12px;line-height:1.5;color:#5C5E6B;">
            Email otomatis dari VibeSec untuk ${escapeHtml(email)}. Jangan dibalas.
          </p>
        </td>
      </tr>`,
  });

  const text = [
    'Password akunmu baru saja diganti',
    '',
    'Kami mengirim email ini setiap kali password berubah supaya kamu tahu kalau ada aktivitas yang bukan dari kamu.',
    '',
    `Waktu                 : ${changedAtLabel}`,
    `Perangkat             : ${deviceLabel}`,
    `Sesi lain dikeluarkan : ${sessionNote}`,
    '',
    'Bukan kamu? Buka vibesec.tifpsdku.com/lupa-password dari browser sendiri untuk mengganti password lagi, lalu hubungi admin.',
    'Kami tidak pernah menyertakan link login di email pemberitahuan.',
    '',
    '---',
    'Email otomatis dari VibeSec. Jangan dibalas.',
  ].join('\n');

  return { subject, html, text };
}
