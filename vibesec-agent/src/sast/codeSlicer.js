import { maskSecretValue } from '../utils/secretMasker.js';

const INLINE_SECRET_PATTERNS = [
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\b(?:sk_live_|sk_test_|sk-proj-|sk-)[0-9A-Za-z_-]{18,}\b/g,
  /\b(?:ghp_[0-9A-Za-z]{25,}|github_pat_[0-9A-Za-z_]{25,})\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bxox[baprs]-[0-9A-Za-z-]{15,}\b/g,
  /\beyJ[0-9A-Za-z_-]{15,}\.eyJ[0-9A-Za-z_-]{15,}\.[0-9A-Za-z_-]{15,}\b/g,
];

const ENV_SENSITIVE_ASSIGN =
  /^(\s*(?:export\s+)?[A-Z0-9_]*(?:PASS|PASSWORD|SECRET|KEY|TOKEN|AUTH|SMTP_PASS)[A-Z0-9_]*\s*=\s*['"]?)([^'"\r\n#]{4,})(['"]?.*)$/i;

/**
 * Menyensor seluruh nilai rahasia yang mungkin muncul di dalam baris kode
 * sebelum dikirim melalui WebSocket (PRD Aturan #3 — Zero Raw Secret Exposure).
 */
export function sanitizeCodeLine(line = '') {
  let safe = String(line);

  for (const regex of INLINE_SECRET_PATTERNS) {
    regex.lastIndex = 0;
    safe = safe.replace(regex, (m) => maskSecretValue(m));
  }

  const envMatch = safe.match(ENV_SENSITIVE_ASSIGN);
  if (envMatch) {
    safe = `${envMatch[1]}${maskSecretValue(envMatch[2].trim())}${envMatch[3]}`;
  }

  return safe;
}

/**
 * Code Slicer (FR-SAST-04):
 * Memotong maksimal +-4 baris di sekitar nomor baris rentan (maks ~9 baris)
 * dan menyensor seluruh API key / password agar tidak pernah mengirim file kode utuh ke server.
 */
export function sliceSafeCodeSnippet(fileContent, targetLine, radius = 4) {
  if (!fileContent || !targetLine || targetLine < 1) return null;

  const lines = String(fileContent).split(/\r?\n/);
  const startLine = Math.max(1, targetLine - radius);
  const endLine = Math.min(lines.length, targetLine + radius);
  const padWidth = String(endLine).length;

  const formatted = [];
  for (let ln = startLine; ln <= endLine; ln += 1) {
    const marker = ln === targetLine ? '>' : ' ';
    const numStr = String(ln).padStart(padWidth, ' ');
    const safeText = sanitizeCodeLine(lines[ln - 1] ?? '').slice(0, 180);
    formatted.push(`${marker} ${numStr} | ${safeText}`);
  }

  return formatted.join('\n');
}
