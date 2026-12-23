/**
 * Taksonomi resmi OWASP Top 10:2025 (A01–A10) beserta pemetaan backward-compatible
 * dari kode enum OWASP Top 10:2021 agar versi vibesec-agent sebelumnya di npmjs
 * tetap berjalan mulus tanpa error sebelum rilis agent v4.0.0.
 */

export const OWASP_2025_CATEGORIES = [
  'A01_BROKEN_ACCESS_CONTROL',
  'A02_SECURITY_MISCONFIGURATION',
  'A03_SOFTWARE_SUPPLY_CHAIN_FAILURES',
  'A04_CRYPTOGRAPHIC_FAILURES',
  'A05_INJECTION',
  'A06_INSECURE_DESIGN',
  'A07_AUTH_FAILURES',
  'A08_DATA_INTEGRITY_FAILURES',
  'A09_LOGGING_ALERTING_FAILURES',
  'A10_EXCEPTIONAL_CONDITIONS',
];

export const ALLOWED_OWASP_2025_SET = new Set(OWASP_2025_CATEGORIES);

/**
 * Label singkat untuk grafik distribusi & ekspor CSV Panel Admin.
 */
export const OWASP_2025_LABELS = {
  A01_BROKEN_ACCESS_CONTROL: 'A01 Broken Access',
  A02_SECURITY_MISCONFIGURATION: 'A02 Misconfiguration',
  A03_SOFTWARE_SUPPLY_CHAIN_FAILURES: 'A03 Supply Chain',
  A04_CRYPTOGRAPHIC_FAILURES: 'A04 Crypto & Secrets',
  A05_INJECTION: 'A05 Injection',
  A06_INSECURE_DESIGN: 'A06 Insecure Design',
  A07_AUTH_FAILURES: 'A07 Authentication',
  A08_DATA_INTEGRITY_FAILURES: 'A08 Data Integrity',
  A09_LOGGING_ALERTING_FAILURES: 'A09 Logging & Alerting',
  A10_EXCEPTIONAL_CONDITIONS: 'A10 Exception Handling',
};

/**
 * Pemetaan kompatibilitas mundur dari enum OWASP Top 10:2021 -> 2025.
 * Memungkinkan vibesec-agent@3.x (npmjs) tetap tersimpan otomatis ke kategori 2025 yang tepat.
 */
const LEGACY_2021_TO_2025_MAP = {
  A02_CRYPTOGRAPHIC_FAILURES: 'A04_CRYPTOGRAPHIC_FAILURES',
  A03_INJECTION: 'A05_INJECTION',
  A05_SECURITY_MISCONFIGURATION: 'A02_SECURITY_MISCONFIGURATION',
};

/**
 * Menormalisasi kategori OWASP mentah (2025 maupun legacy 2021) menjadi enum OWASP Top 10:2025 valid.
 * Mengembalikan null apabila tidak dikenali.
 */
export function normalizeOwaspCategory(rawCategory) {
  if (!rawCategory || typeof rawCategory !== 'string') return null;
  const trimmed = rawCategory.trim().toUpperCase();
  if (ALLOWED_OWASP_2025_SET.has(trimmed)) return trimmed;
  if (LEGACY_2021_TO_2025_MAP[trimmed]) return LEGACY_2021_TO_2025_MAP[trimmed];
  return null;
}

/**
 * Mengembalikan kode 3 huruf OWASP 2025 (mis. 'A04') untuk log real-time.
 */
export function toOwasp2025ShortCode(rawCategoryOrCode, ruleCode = '') {
  const normalized = normalizeOwaspCategory(rawCategoryOrCode);
  if (normalized) return normalized.slice(0, 3);

  // Jika agent lama mengirim kode singkat 3 huruf ('A02'/'A03'/'A05') bersama rule_code lama
  const upper = String(rawCategoryOrCode || '').trim().toUpperCase();
  const rule = String(ruleCode || '').trim().toUpperCase();
  if (rule.includes('_A02_') || rule.startsWith('SAST_A02_')) return 'A04';
  if (rule.includes('_A03_') || rule.startsWith('SAST_A03_')) return 'A05';
  if (rule.includes('_A05_') || rule.startsWith('SAST_A05_')) return 'A02';
  if (/^A(0[1-9]|10)$/.test(upper)) return upper;
  return null;
}
