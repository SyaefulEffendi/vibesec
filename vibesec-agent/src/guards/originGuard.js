const ALLOWED_LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * Origin Guard ketat pada Local Agent (FR-CONN-01 & FR-DAST-06).
 * Memblokir URL non-localhost dan mencegah redirect keluar ke domain publik.
 */
export function assertLocalhostOrigin(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    throw new Error(`URL target tidak valid: ${rawUrl}`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Protokol ditolak (${parsed.protocol}). Hanya http:// atau https:// lokal yang diizinkan.`);
  }

  if (parsed.username || parsed.password) {
    throw new Error('URL target tidak boleh mengandung username/password.');
  }

  const host = parsed.hostname.toLowerCase();
  if (!ALLOWED_LOCAL_HOSTS.has(host)) {
    throw new Error(
      `DIBLOKIR OLEH ORIGIN GUARD: Host "${host}" bukan localhost/127.0.0.1.`
    );
  }

  return parsed.origin;
}

export function isLocalhostUrl(rawUrl) {
  try {
    assertLocalhostOrigin(rawUrl);
    return true;
  } catch {
    return false;
  }
}
