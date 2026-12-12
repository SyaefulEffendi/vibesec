const ALLOWED_LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * Validasi ketat URL target lokal sesuai FR-CONN-01 (Anti-Bypass).
 * Menolak domain publik, IP publik, maupun kredensial embedded (user@host).
 */
export function validateLocalhostUrl(rawInput) {
  if (typeof rawInput !== 'string' || !rawInput.trim()) {
    return {
      valid: false,
      error: 'URL target wajib diisi (contoh: http://localhost:3000).',
    };
  }

  let parsed;
  try {
    parsed = new URL(rawInput.trim());
  } catch {
    return {
      valid: false,
      error: 'Format URL tidak valid. Gunakan http://localhost:<port> atau http://127.0.0.1:<port>.',
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      error: 'Protokol harus http:// atau https://.',
    };
  }

  if (parsed.username || parsed.password) {
    return {
      valid: false,
      error: 'URL tidak boleh mengandung kredensial (username/password).',
    };
  }

  const host = parsed.hostname.toLowerCase();
  if (!ALLOWED_LOCAL_HOSTS.has(host)) {
    return {
      valid: false,
      error:
        'VibeSec hanya menguji http://localhost atau http://127.0.0.1. Domain publik ditolak demi etika pengujian.',
    };
  }

  const portNum = parsed.port
    ? Number(parsed.port)
    : parsed.protocol === 'https:'
      ? 443
      : 80;

  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    return {
      valid: false,
      error: 'Nomor port harus berada pada rentang 1 sampai 65535.',
    };
  }

  return {
    valid: true,
    normalizedUrl: `${parsed.protocol}//${parsed.hostname}:${portNum}`,
    origin: `${parsed.protocol}//${parsed.hostname}:${portNum}`,
    port: portNum,
  };
}
