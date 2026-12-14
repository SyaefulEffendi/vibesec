import { assertLocalhostOrigin, isLocalhostUrl } from '../guards/originGuard.js';
import { createFinding } from './findingFactory.js';

const CATEGORY = 'A07_AUTH_FAILURES';
const LOGIN_ENDPOINT_REGEX = /\/(login|signin|sign-in|masuk|authenticate)(\/|\?|$)/i;
const RATE_LIMIT_PROBE_ATTEMPTS = 7;

/**
 * Mem-parse satu header Set-Cookie mentah menjadi nama & atribut keamanan.
 */
function parseRawSetCookie(rawHeader) {
  const parts = String(rawHeader || '')
    .split(';')
    .map((p) => p.trim())
    .filter(Boolean);

  if (parts.length === 0) return null;
  const eqIdx = parts[0].indexOf('=');
  if (eqIdx <= 0) return null;

  const name = parts[0].slice(0, eqIdx).trim();
  const value = parts[0].slice(eqIdx + 1).trim();

  // Abaikan cookie penghapusan sesi (logout)
  const attrStr = parts.slice(1).join('; ');
  if (!value || /max-age\s*=\s*0\b/i.test(attrStr)) return null;

  const httpOnly = parts.slice(1).some((a) => a.toLowerCase() === 'httponly');
  const secure = parts.slice(1).some((a) => a.toLowerCase() === 'secure');
  const sameSitePart = parts.slice(1).find((a) => /^samesite\s*=/i.test(a));
  const sameSite = sameSitePart ? sameSitePart.split('=')[1]?.trim() || null : null;

  return {
    name,
    httpOnly,
    secure,
    sameSite,
    rawFlags: parts.slice(1).join('; ') || '(tidak ada atribut keamanan)',
  };
}

/**
 * OWASP A07: Identification and Authentication Failures (FR-OWASP-07)
 * 1. Audit atribut Cookie Sesi (HttpOnly & SameSite = PERINGATAN; Secure di http://localhost = INFO)
 * 2. Audit Hygiene Form Autentikasi (type="password", autocomplete)
 * 3. Controlled Login Rate-Limit Check (6-7 percobaan gagal terkontrol dengan akun sintetis)
 */
export async function runA07AuthAndCookieAudit({
  pwSession,
  targetUrl,
  preAuthResult,
  sniffer,
  shouldStop = () => false,
  onFinding,
}) {
  const findings = [];
  const emit = (finding) => {
    findings.push(finding);
    onFinding?.(finding);
  };

  const primaryOrigin = new URL(targetUrl).origin;
  const backendOrigin = sniffer.getPrimaryBackend()?.origin || primaryOrigin;
  const isHttpLocal = targetUrl.startsWith('http://');

  // === 1. AUDIT ATRIBUT COOKIE SESI ===
  const rawSetCookies = sniffer.getCapturedSetCookies ? sniffer.getCapturedSetCookies() : [];
  const parsedCookies = new Map(); // name -> { name, origin, url, httpOnly, secure, sameSite, rawFlags }

  for (const entry of rawSetCookies) {
    const parsed = parseRawSetCookie(entry.header);
    if (!parsed) continue;
    parsedCookies.set(parsed.name, {
      ...parsed,
      origin: entry.origin,
      url: entry.url,
    });
  }

  // Fallback ke Playwright context.cookies() jika cookie sudah terpasang sebelum sniffer
  if (parsedCookies.size === 0 && pwSession?.context) {
    const jarCookies = await pwSession.context.cookies().catch(() => []);
    for (const c of jarCookies) {
      if (!c.value) continue;
      parsedCookies.set(c.name, {
        name: c.name,
        origin: primaryOrigin,
        url: targetUrl,
        httpOnly: Boolean(c.httpOnly),
        secure: Boolean(c.secure),
        sameSite: c.sameSite || null,
        rawFlags: `HttpOnly=${Boolean(c.httpOnly)}; SameSite=${c.sameSite || 'none'}; Secure=${Boolean(c.secure)}`,
      });
    }
  }

  const cookieList = Array.from(parsedCookies.values());
  if (cookieList.length > 0) {
    const insecureCookies = [];
    const missingSecureLocal = [];

    for (const ck of cookieList) {
      const missingFlags = [];
      if (!ck.httpOnly) missingFlags.push('HttpOnly');
      if (!ck.sameSite || !/^(lax|strict)$/i.test(ck.sameSite)) {
        missingFlags.push('SameSite (Lax/Strict)');
      }
      if (missingFlags.length > 0) {
        insecureCookies.push({ ...ck, missingFlags });
      }
      if (!ck.secure) {
        missingSecureLocal.push(ck);
      }
    }

    if (insecureCookies.length > 0) {
      const first = insecureCookies[0];
      const summary = insecureCookies
        .map((c) => `Cookie "${c.name}" belum memiliki flag ${c.missingFlags.join(' & ')}`)
        .join('; ');

      emit(
        createFinding({
          rule_code: 'OWASP_A07_COOKIE_FLAGS',
          owasp_category: CATEGORY,
          status_badge: 'PERINGATAN',
          severity: 'HIGH',
          check_title: `Atribut Cookie Sesi Tidak Aman (${first.name})`,
          technical_detail: `${summary}. Tanpa HttpOnly cookie mudah dicuri via XSS; tanpa SameSite sesi rentan CSRF.`,
          target_origin: first.origin,
          target_url: first.url,
          evidence_payload: `Set-Cookie "${first.name}" flags: ${first.rawFlags}`,
        })
      );
    } else {
      const first = cookieList[0];
      emit(
        createFinding({
          rule_code: 'OWASP_A07_COOKIE_FLAGS',
          owasp_category: CATEGORY,
          status_badge: 'LULUS',
          severity: 'NONE',
          check_title: `Cookie Sesi Terlindungi HttpOnly & SameSite (${first.name})`,
          technical_detail: `Seluruh ${cookieList.length} cookie sesi yang tertangkap telah mengaktifkan atribut HttpOnly dan SameSite=Lax/Strict.`,
          target_origin: first.origin,
          target_url: first.url,
        })
      );
    }

    // Flag Secure pada http://localhost selalu INFO (tidak mengurangi skor)
    if (missingSecureLocal.length > 0) {
      const first = missingSecureLocal[0];
      emit(
        createFinding({
          rule_code: 'OWASP_A07_COOKIE_SECURE_LOCAL',
          owasp_category: CATEGORY,
          status_badge: isHttpLocal ? 'INFO' : 'PERINGATAN',
          severity: isHttpLocal ? 'LOW' : 'MEDIUM',
          check_title: isHttpLocal
            ? `Cookie "${first.name}" Tanpa Flag Secure (Catatan Produksi HTTPS)`
            : `Cookie "${first.name}" Tidak Mengaktifkan Flag Secure di HTTPS`,
          technical_detail: isHttpLocal
            ? `Cookie "${first.name}" belum memiliki atribut Secure. Di http://localhost hal ini wajar agar cookie dapat dikirim tanpa HTTPS (status INFO, tidak mengurangi skor), namun wajib aktif di produksi HTTPS.`
            : `Cookie "${first.name}" dikirim melalui HTTPS tanpa flag Secure.`,
          target_origin: first.origin,
          target_url: first.url,
          evidence_payload: `Cookie "${first.name}" -> Secure=false (${first.rawFlags})`,
        })
      );
    }
  }

  // === 2. AUDIT HYGIENE FORM AUTENTIKASI ===
  const authForms = (preAuthResult?.discoveredForms || []).filter((f) => {
    const p = new URL(f.pageUrl).pathname;
    return f.hasPasswordInput || /\/(login|register|signup|masuk|daftar|reset)/i.test(p);
  });

  const hygieneIssues = [];
  for (const form of authForms) {
    for (const fld of form.fields || []) {
      const nameId = `${fld.name} ${fld.id}`.toLowerCase();
      if (/(password|passwd|sandi|pwd)/i.test(nameId) && fld.type !== 'password') {
        hygieneIssues.push({
          url: form.pageUrl,
          selector: fld.selector,
          reason: `Kolom kata sandi "${fld.selector}" menggunakan type="${fld.type}" bukan type="password".`,
        });
      }
    }
  }

  if (hygieneIssues.length > 0) {
    const first = hygieneIssues[0];
    emit(
      createFinding({
        rule_code: 'OWASP_A07_AUTH_FORM_HYGIENE',
        owasp_category: CATEGORY,
        status_badge: 'PERINGATAN',
        severity: 'MEDIUM',
        check_title: 'Konfigurasi Input Kata Sandi Form Autentikasi Kurang Aman',
        technical_detail: hygieneIssues.map((h) => h.reason).join(' '),
        target_origin: new URL(first.url).origin,
        target_url: first.url,
        element_selector: first.selector,
        evidence_payload: first.reason,
      })
    );
  }

  // === 3. CONTROLLED LOGIN RATE-LIMIT CHECK (6-7 PERCOBAAN GAGAL TERKONTROL) ===
  const capturedApis = sniffer.getCapturedApiEndpoints();
  let loginEndpoint = capturedApis.find(
    (ep) => ep.method === 'POST' && isLocalhostUrl(ep.url) && LOGIN_ENDPOINT_REGEX.test(ep.pathname)
  );

  // Fallback jika user melewati Fase 2 tetapi backend terdeteksi memiliki /api/auth/login
  if (!loginEndpoint && backendOrigin !== primaryOrigin) {
    const fallbackUrl = `${backendOrigin}/api/auth/login`;
    assertLocalhostOrigin(fallbackUrl);
    try {
      const probe = await fetch(fallbackUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'vibesec.ratelimit.check@localhost.invalid',
          password: 'InvalidProbePass!999',
        }),
        signal: AbortSignal.timeout(3000),
      });
      if ([400, 401, 403, 422, 429].includes(probe.status)) {
        loginEndpoint = {
          method: 'POST',
          origin: backendOrigin,
          pathname: '/api/auth/login',
          url: fallbackUrl,
        };
      }
    } catch {
      // noop
    }
  }

  if (loginEndpoint && !shouldStop()) {
    const loginUrl = `${loginEndpoint.origin}${loginEndpoint.pathname}`;
    assertLocalhostOrigin(loginUrl);

    let rateLimited = false;
    let rateLimitEvidence = '';
    const statuses = [];

    for (let attempt = 1; attempt <= RATE_LIMIT_PROBE_ATTEMPTS; attempt += 1) {
      if (shouldStop()) break;
      try {
        const res = await fetch(loginUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            email: 'vibesec.ratelimit.check@localhost.invalid',
            password: `InvalidProbePass!${attempt}`,
          }),
          signal: AbortSignal.timeout(3500),
        });

        statuses.push(res.status);
        const retryAfter = res.headers.get('retry-after');
        const rlLimit = res.headers.get('x-ratelimit-limit') || res.headers.get('ratelimit-limit');

        if (res.status === 429) {
          rateLimited = true;
          rateLimitEvidence = `Percobaan ke-${attempt} dibatasi dengan HTTP 429 Too Many Requests${retryAfter ? ` (Retry-After: ${retryAfter}s)` : ''}${rlLimit ? ` (Limit: ${rlLimit})` : ''}.`;
          break;
        }
        if (rlLimit && attempt >= 5) {
          // Header rate-limit aktif tercatat meskipun limit > 7
          rateLimited = true;
          rateLimitEvidence = `Header X-RateLimit-Limit: ${rlLimit} terdeteksi aktif pada endpoint login.`;
          break;
        }
      } catch {
        break;
      }
    }

    if (rateLimited) {
      emit(
        createFinding({
          rule_code: 'OWASP_A07_LOGIN_RATE_LIMIT',
          owasp_category: CATEGORY,
          status_badge: 'LULUS',
          severity: 'NONE',
          check_title: 'Rate Limiting Login Aktif (Anti Brute-Force)',
          technical_detail: `${rateLimitEvidence} Endpoint ${loginUrl} terlindungi dari percobaan tebak password berulang.`,
          target_origin: loginEndpoint.origin,
          target_url: loginUrl,
          evidence_payload: `Status percobaan: [${statuses.join(', ')}]`,
        })
      );
    } else if (statuses.length >= 5) {
      emit(
        createFinding({
          rule_code: 'OWASP_A07_LOGIN_RATE_LIMIT',
          owasp_category: CATEGORY,
          status_badge: 'PERINGATAN',
          severity: 'HIGH',
          check_title: `Endpoint Login Tanpa Rate Limiting (${loginEndpoint.pathname})`,
          technical_detail: `Endpoint ${loginUrl} menerima ${statuses.length} percobaan login gagal berturut-turut tanpa mengembalikan HTTP 429 Too Many Requests maupun header rate-limit (status: ${statuses.join(', ')}).`,
          target_origin: loginEndpoint.origin,
          target_url: loginUrl,
          evidence_payload: `POST ${loginUrl} x${statuses.length} -> [${statuses.join(', ')}], tanpa Retry-After / X-RateLimit-Limit`,
        })
      );
    }
  }

  return findings;
}
