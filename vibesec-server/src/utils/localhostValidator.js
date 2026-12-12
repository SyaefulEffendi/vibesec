const ALLOWED_LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * Validasi ketat URL target lokal sesuai FR-CONN-01 (Anti-SSRF & Anti-Bypass).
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
        'VibeSec hanya mengizinkan target http://localhost atau http://127.0.0.1. Domain publik ditolak secara permanen.',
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

  const origin = `${parsed.protocol}//${parsed.hostname}:${portNum}`;
  return {
    valid: true,
    normalizedUrl: origin,
    origin,
    hostname: host,
    port: portNum,
  };
}

export function isLocalhostTarget(rawInput) {
  return validateLocalhostUrl(rawInput).valid;
}
