/**
 * Sensor karakter tengah secret/API key sebelum dikirim melalui WebSocket
 * (PRD v2.1.0 Aturan #3 — Privasi & Keamanan).
 * Contoh: "AIzaSyD1234567890abcdef9xYz" -> "AIzaSyD...9xYz"
 */
export function maskSecretValue(secret) {
  if (typeof secret !== 'string') return '';
  const trimmed = secret.trim();
  if (trimmed.length <= 10) {
    return `${trimmed.slice(0, 2)}***${trimmed.slice(-2)}`;
  }
  const head = trimmed.slice(0, 7);
  const tail = trimmed.slice(-4);
  return `${head}...${tail}`;
}
