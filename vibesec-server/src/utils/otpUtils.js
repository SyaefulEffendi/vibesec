import crypto from 'node:crypto';

export const OTP_LENGTH = 6;
export const OTP_TTL_MINUTES = 5;
export const OTP_TTL_MS = OTP_TTL_MINUTES * 60 * 1000;
export const OTP_COOLDOWN_SECONDS = 60;
export const OTP_COOLDOWN_MS = OTP_COOLDOWN_SECONDS * 1000;
export const OTP_WINDOW_MINUTES = 15;
export const OTP_WINDOW_MS = OTP_WINDOW_MINUTES * 60 * 1000;
export const OTP_MAX_REQUESTS_PER_WINDOW = 3;
export const OTP_MAX_ATTEMPTS = 5;

const WIB_TIMEZONE = 'Asia/Jakarta';

function getOtpSecret() {
  return process.env.OTP_PEPPER || process.env.JWT_SECRET || 'vibesec-default-otp-pepper';
}

export function generateOtpCode() {
  return String(crypto.randomInt(0, 1_000_000)).padStart(OTP_LENGTH, '0');
}

/**
 * Menghasilkan hash SHA-256 sepanjang 64 karakter hex yang terikat
 * pada kode OTP, email, dan purpose (REGISTER / RESET_PASSWORD).
 */
export function hashOtpCode(otpCode, email, purpose = 'REGISTER') {
  const normalizedEmail = String(email || '').trim().toLowerCase();
  const payload = `${purpose}:${normalizedEmail}:${String(otpCode || '').trim()}`;
  return crypto.createHmac('sha256', getOtpSecret()).update(payload).digest('hex');
}

export function verifyOtpHash(otpCode, email, purpose, storedHash) {
  if (!storedHash || typeof storedHash !== 'string' || storedHash.length !== 64) {
    return false;
  }
  const computedHash = hashOtpCode(otpCode, email, purpose);
  const a = Buffer.from(computedHash, 'hex');
  const b = Buffer.from(storedHash, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function generateVerifiedToken() {
  return crypto.randomBytes(32).toString('hex');
}

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatWibTime(date = new Date()) {
  const parts = new Intl.DateTimeFormat('id-ID', {
    timeZone: WIB_TIMEZONE,
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).formatToParts(date);

  const hh = parts.find((p) => p.type === 'hour')?.value || '00';
  const mm = parts.find((p) => p.type === 'minute')?.value || '00';
  return `${hh}:${mm} WIB`;
}

export function formatWibDateTime(date = new Date()) {
  const datePart = new Intl.DateTimeFormat('id-ID', {
    timeZone: WIB_TIMEZONE,
    day: 'numeric',
    month: 'short',
    year: 'numeric',
  }).format(date);
  return `${datePart} pukul ${formatWibTime(date)}`;
}

export function parseDeviceLabel(userAgent = '') {
  const ua = String(userAgent || '');
  let browser = 'Browser';
  if (/Edg\//i.test(ua)) browser = 'Edge';
  else if (/OPR\/|Opera/i.test(ua)) browser = 'Opera';
  else if (/Chrome\//i.test(ua) && !/Chromium/i.test(ua)) browser = 'Chrome';
  else if (/Firefox\//i.test(ua)) browser = 'Firefox';
  else if (/Safari\//i.test(ua) && !/Chrome\//i.test(ua)) browser = 'Safari';
  else if (/curl|Postman|Insomnia|node/i.test(ua)) browser = 'API Client';

  let os = 'perangkatmu';
  if (/Windows/i.test(ua)) os = 'Windows';
  else if (/Android/i.test(ua)) os = 'Android';
  else if (/iPhone|iPad|iOS/i.test(ua)) os = 'iOS';
  else if (/Macintosh|Mac OS X/i.test(ua)) os = 'macOS';
  else if (/Linux/i.test(ua)) os = 'Linux';

  return `${browser} di ${os}`;
}
