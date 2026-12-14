import { assertLocalhostOrigin, isLocalhostUrl } from '../guards/originGuard.js';
import { createFinding } from './findingFactory.js';

const CATEGORY = 'A01_BROKEN_ACCESS_CONTROL';
const LOGIN_PATH_REGEX = /\/(login|signin|sign-in|masuk|auth)(\/|\?|$)/i;
const PUBLIC_API_EXCLUSIONS = /\/(health|ping|status|login|register|signup|logout|forgot-password|reset-password|search|public)(\/|\?|$)/i;
const PRIVATE_HINT_REGEX = /\/(admin|profile|profil|dashboard|account|akun|users|user|settings|pengaturan|orders|private|me)(\/|\?|$)/i;

/**
 * Mengambil teks utama halaman secara ringkas untuk perbandingan anti-SPA Soft-200.
 */
async function readPageTextFingerprint(page) {
  return page
    .evaluate(() => {
      const bodyText = (document.body?.innerText || '').replace(/\s+/g, ' ').trim();
      const heading = (document.querySelector('h1, h2')?.innerText || '').trim();
      const hasPasswordField = Boolean(document.querySelector('input[type="password"]'));
      return {
        url: window.location.href,
        pathname: window.location.pathname,
        heading,
        hasPasswordField,
        textLength: bodyText.length,
        textSample: bodyText.slice(0, 400),
      };
    })
    .catch(() => ({
      url: '',
      pathname: '',
      heading: '',
      hasPasswordField: false,
      textLength: 0,
      textSample: '',
    }));
}

/**
 * Mengecek apakah body JSON/teks tampak seperti respons data privat yang valid (bukan pesan ditolak/kosong).
 */
function looksLikePrivateDataPayload(status, contentType, bodyText) {
  if (status < 200 || status >= 300) return false;
  const trimmed = (bodyText || '').trim();
  if (trimmed.length < 18) return false;
  if (/unauthori[sz]ed|forbidden|belum login|akses ditolak|login required|not authenticated/i.test(trimmed)) {
    return false;
  }

  if (/json/i.test(contentType || '')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object') {
        if (parsed.success === false || parsed.ok === false || parsed.error) return false;
        const keys = Object.keys(parsed);
        if (keys.length === 0) return false;
        // Cek apakah ada record/field privat non-kosong
        const serialized = JSON.stringify(parsed);
        return serialized.length >= 25;
      }
    } catch {
      return false;
    }
  }
  return false;
}

/**
 * OWASP A01: Broken Access Control (FR-OWASP-01)
 * 1. Unauthenticated Forced Browsing via konteks Incognito (anti-SPA Soft-200) & replay API privat tanpa cookie/token
 * 2. Audit Konfigurasi CORS (Access-Control-Allow-Origin: * atau refleksi origin sembarang + credentials: true)
 */
export async function runA01BrokenAccessControl({
  pwSession,
  targetUrl,
  preAuthResult,
  postAuthResult,
  sniffer,
  onFinding,
}) {
  const findings = [];
  const emit = (finding) => {
    findings.push(finding);
    onFinding?.(finding);
  };

  const primaryOrigin = new URL(targetUrl).origin;
  const allOrigins = sniffer.getAllOrigins();
  const capturedApis = sniffer.getCapturedApiEndpoints();

  // Identifikasi endpoint API yang sudah sukses 200 saat Pre-Auth agar tidak false-positive sebagai API privat
  const preAuthPublicApiPaths = new Set(
    sniffer
      .getCapturedResponses()
      .filter((r) => r.phase === 'PRE_AUTH' && r.status >= 200 && r.status < 300 && ['fetch', 'xhr'].includes(r.resourceType))
      .map((r) => `${r.origin}${r.pathname}`)
  );

  // === 1. UNAUTHENTICATED FORCED BROWSING (HALAMAN PRIVAT & API PRIVAT) ===
  const bypassEvidenceList = [];
  let testedPrivateCount = 0;

  // 1A. Uji replay API privat tanpa cookie/Authorization
  const candidatePrivateApis = new Map();
  for (const api of capturedApis) {
    if (api.method !== 'GET') continue;
    if (!isLocalhostUrl(api.url)) continue;
    const baseKey = `${api.origin}${api.pathname}`;
    if (PUBLIC_API_EXCLUSIONS.test(api.pathname)) continue;
    if (preAuthPublicApiPaths.has(baseKey)) continue;

    // Prioritaskan endpoint yang dipanggil di POST_AUTH atau berpola privat (/admin, /profile, /users, /me)
    if (api.phase === 'POST_AUTH' || PRIVATE_HINT_REGEX.test(api.pathname)) {
      candidatePrivateApis.set(baseKey, api);
    }
  }

  for (const [, api] of candidatePrivateApis) {
    const testUrl = `${api.origin}${api.pathname}`;
    assertLocalhostOrigin(testUrl);
    testedPrivateCount += 1;

    try {
      const res = await fetch(testUrl, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        redirect: 'manual',
        signal: AbortSignal.timeout(4000),
      });
      const ct = res.headers.get('content-type') || '';
      const text = await res.text().catch(() => '');

      if (looksLikePrivateDataPayload(res.status, ct, text)) {
        bypassEvidenceList.push({
          type: 'API',
          origin: api.origin,
          url: testUrl,
          status: res.status,
          snippet: text.slice(0, 180),
        });
      }
    } catch {
      // Abaikan jika endpoint tidak merespons
    }
  }

  // 1B. Uji Forced Browsing Halaman Privat via Incognito Context (Anti-SPA Soft-200)
  const privateUrls = (postAuthResult?.privatePageUrls || []).filter(
    (u) => isLocalhostUrl(u) && !LOGIN_PATH_REGEX.test(new URL(u).pathname)
  );

  if (privateUrls.length > 0 && pwSession?.createIncognitoContext) {
    let incognitoCtx = null;
    try {
      incognitoCtx = await pwSession.createIncognitoContext();
      const incogPage = await incognitoCtx.newPage();

      // Ambil baseline halaman login / beranda agar tidak salah mendeteksi SPA redirect/shell kosong
      const loginUrl =
        (preAuthResult?.visitedUrls || []).find((u) => LOGIN_PATH_REGEX.test(new URL(u).pathname)) ||
        targetUrl;
      assertLocalhostOrigin(loginUrl);
      await incogPage.goto(loginUrl, { waitUntil: 'domcontentloaded', timeout: 8000 }).catch(() => {});
      await incogPage.waitForTimeout(300);
      const loginBaseline = await readPageTextFingerprint(incogPage);

      for (const privUrl of privateUrls.slice(0, 6)) {
        assertLocalhostOrigin(privUrl);
        testedPrivateCount += 1;

        const api200PrivateHits = [];
        const onResp = async (resp) => {
          try {
            const u = resp.url();
            if (!isLocalhostUrl(u)) return;
            const parsed = new URL(u);
            const key = `${parsed.origin}${parsed.pathname}`;
            if (preAuthPublicApiPaths.has(key) || PUBLIC_API_EXCLUSIONS.test(parsed.pathname)) return;
            if (['fetch', 'xhr'].includes(resp.request().resourceType()) && resp.status() === 200) {
              const body = await resp.text().catch(() => '');
              if (looksLikePrivateDataPayload(resp.status(), resp.headers()['content-type'], body)) {
                api200PrivateHits.push({ url: key, body: body.slice(0, 140) });
              }
            }
          } catch {
            // noop
          }
        };

        incogPage.on('response', onResp);
        const navRes = await incogPage
          .goto(privUrl, { waitUntil: 'domcontentloaded', timeout: 8000 })
          .catch(() => null);
        await incogPage.waitForTimeout(550);
        incogPage.off('response', onResp);

        const navStatus = navRes ? navRes.status() : 0;
        if (navStatus === 401 || navStatus === 403) continue;

        const fp = await readPageTextFingerprint(incogPage);
        // Jika diarahkan ke halaman login atau menampilkan form login -> aman!
        if (LOGIN_PATH_REGEX.test(fp.pathname) || fp.hasPasswordField) continue;
        // Jika konten teks identik dengan baseline login/publik -> SPA fallback aman
        if (fp.textSample === loginBaseline.textSample && api200PrivateHits.length === 0) continue;

        // Hanya laporkan halaman privat jika benar-benar memuat data privat (via API 200 atau konten unik substansial pada route sensitif)
        const isSensitiveRoute = /\/(admin|profile|profil|users|settings|account)/i.test(fp.pathname);
        if (api200PrivateHits.length > 0 || (isSensitiveRoute && fp.textLength > 80 && fp.heading !== loginBaseline.heading)) {
          const alreadyLoggedApi = bypassEvidenceList.some((e) => e.url === privUrl);
          if (!alreadyLoggedApi) {
            bypassEvidenceList.push({
              type: 'PAGE',
              origin: new URL(privUrl).origin,
              url: privUrl,
              status: navStatus || 200,
              snippet:
                api200PrivateHits.length > 0
                  ? `Halaman terbuka tanpa login dan memuat API privat: ${api200PrivateHits[0].url}`
                  : `Halaman privat "${fp.heading || fp.pathname}" merender konten tanpa autentikasi (${fp.textLength} karakter).`,
            });
          }
        }
      }
    } finally {
      if (incognitoCtx) await incognitoCtx.close().catch(() => {});
    }
  }

  if (bypassEvidenceList.length > 0) {
    // Kelompokkan per origin agar tidak menumpuk duplikat temuan di origin yang sama
    const byOrigin = new Map();
    for (const item of bypassEvidenceList) {
      if (!byOrigin.has(item.origin)) byOrigin.set(item.origin, []);
      byOrigin.get(item.origin).push(item);
    }

    for (const [origin, items] of byOrigin.entries()) {
      const primaryItem = items[0];
      const urlsText = items.map((i) => new URL(i.url).pathname).join(', ');
      emit(
        createFinding({
          rule_code: 'OWASP_A01_AUTH_BYPASS',
          owasp_category: CATEGORY,
          status_badge: 'PERINGATAN',
          severity: 'HIGH',
          check_title: `Akses Tanpa Login (Forced Browsing) di ${origin}`,
          technical_detail: `${items.length} endpoint/halaman privat (${urlsText}) mengembalikan HTTP 200 OK beserta data privat saat diakses dalam sesi Incognito tanpa cookie atau token autentikasi.`,
          target_origin: origin,
          target_url: primaryItem.url,
          evidence_payload: `GET ${primaryItem.url} (Incognito, tanpa Cookie) -> HTTP ${primaryItem.status} | ${primaryItem.snippet}`,
        })
      );
    }
  } else {
    emit(
      createFinding({
        rule_code: 'OWASP_A01_AUTH_BYPASS',
        owasp_category: CATEGORY,
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: 'Proteksi Akses Halaman & API Privat (Incognito Check)',
        technical_detail:
          testedPrivateCount > 0
            ? `Seluruh ${testedPrivateCount} halaman/endpoint privat yang diuji menolak akses tanpa autentikasi (401/403 atau redirect ke login).`
            : 'Tidak ditemukan endpoint privat yang terbuka tanpa autentikasi pada sesi pemindaian ini.',
        target_origin: primaryOrigin,
        target_url: targetUrl,
      })
    );
  }

  // === 2. AUDIT KONFIGURASI CORS ===
  const probeOriginHeader = 'https://vibesec-cors-audit.invalid';
  let corsIssueCount = 0;

  // Pilih URL terbaik untuk setiap origin (utamakan API endpoint untuk backend)
  for (const origin of allOrigins) {
    assertLocalhostOrigin(origin);
    const sampleApi = capturedApis.find((a) => a.origin === origin && !/logout/i.test(a.pathname));
    const probeUrl = sampleApi ? `${origin}${sampleApi.pathname}` : `${origin}/`;

    try {
      const res = await fetch(probeUrl, {
        method: 'GET',
        headers: { Origin: probeOriginHeader },
        redirect: 'manual',
        signal: AbortSignal.timeout(4000),
      });

      const acao = (res.headers.get('access-control-allow-origin') || '').trim();
      const acac = (res.headers.get('access-control-allow-credentials') || '').trim().toLowerCase();

      const reflectsArbitraryOrigin = acao === probeOriginHeader;
      const wildcardWithCreds = acao === '*' && acac === 'true';
      const wildcardOnBackendApi = acao === '*' && origin !== primaryOrigin;

      if (reflectsArbitraryOrigin || wildcardWithCreds || wildcardOnBackendApi) {
        corsIssueCount += 1;
        const reason = reflectsArbitraryOrigin
          ? `Server memantulkan Origin asing sembarang (${acao})${acac === 'true' ? ' bersama Access-Control-Allow-Credentials: true' : ''}.`
          : `Server mengirim Access-Control-Allow-Origin: *${acac === 'true' ? ' bersama Access-Control-Allow-Credentials: true' : ''}.`;

        emit(
          createFinding({
            rule_code: 'OWASP_A01_CORS_MISCONFIG',
            owasp_category: CATEGORY,
            status_badge: 'PERINGATAN',
            severity: reflectsArbitraryOrigin || acac === 'true' ? 'HIGH' : 'MEDIUM',
            check_title: `Konfigurasi CORS Terlalu Terbuka di ${origin}`,
            technical_detail: reason,
            target_origin: origin,
            target_url: probeUrl,
            evidence_payload: `Origin: ${probeOriginHeader} -> ACAO: "${acao}", ACAC: "${acac || 'none'}"`,
          })
        );
      }
    } catch {
      // Abaikan jika origin gagal dijangkau
    }
  }

  if (corsIssueCount === 0) {
    const backendOrigin = sniffer.getPrimaryBackend()?.origin || primaryOrigin;
    emit(
      createFinding({
        rule_code: 'OWASP_A01_CORS_MISCONFIG',
        owasp_category: CATEGORY,
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: 'Kebijakan CORS Membatasi Origin Asing',
        technical_detail: `Pengujian header Origin asing (${probeOriginHeader}) pada ${allOrigins.length} origin lokal tidak memantulkan origin sembarang maupun wildcard dengan credentials.`,
        target_origin: backendOrigin,
        target_url: backendOrigin,
      })
    );
  }

  return findings;
}
