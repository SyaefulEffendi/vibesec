import { assertLocalhostOrigin } from '../guards/originGuard.js';
import { maskSecretValue } from '../utils/secretMasker.js';
import { createFinding } from './findingFactory.js';

const CATEGORY = 'A05_SECURITY_MISCONFIGURATION';

const REQUIRED_HEADERS = [
  { key: 'content-security-policy', label: 'Content-Security-Policy' },
  { key: 'x-frame-options', label: 'X-Frame-Options' },
  { key: 'x-content-type-options', label: 'X-Content-Type-Options' },
  { key: 'referrer-policy', label: 'Referrer-Policy' },
];

const SENSITIVE_FILE_PROBES = [
  {
    path: '/.env',
    label: 'Environment File (/.env)',
    validate: (body, ct) => !looksLikeHtmlDocument(body, ct) && /^[A-Z][A-Z0-9_]{2,}\s*=\s*.+/m.test(body),
  },
  {
    path: '/.env.local',
    label: 'Local Environment File (/.env.local)',
    validate: (body, ct) => !looksLikeHtmlDocument(body, ct) && /^[A-Z][A-Z0-9_]{2,}\s*=\s*.+/m.test(body),
  },
  {
    path: '/.git/config',
    label: 'Git Config (/.git/config)',
    validate: (body, ct) =>
      !looksLikeHtmlDocument(body, ct) &&
      /\[core\]/i.test(body) &&
      /(repositoryformatversion|\[remote\s)/i.test(body),
  },
  {
    path: '/backup.sql',
    label: 'SQL Database Dump (/backup.sql)',
    validate: (body, ct) =>
      !looksLikeHtmlDocument(body, ct) &&
      /(CREATE\s+TABLE|INSERT\s+INTO|--\s*(MySQL|PostgreSQL|MariaDB)\s+dump)/i.test(body),
  },
  {
    path: '/phpinfo.php',
    label: 'PHP Info Exposure (/phpinfo.php)',
    validate: (body) => /PHP Version/i.test(body) && /phpinfo\(\)/i.test(body),
  },
  {
    path: '/swagger.json',
    label: 'OpenAPI / Swagger Schema (/swagger.json)',
    validate: (body, ct) => {
      if (looksLikeHtmlDocument(body, ct)) return false;
      try {
        const parsed = JSON.parse(body);
        return Boolean((parsed.openapi || parsed.swagger) && parsed.paths);
      } catch {
        return false;
      }
    },
  },
];

const STACK_TRACE_REGEX =
  /(Traceback \(most recent call last\):|\bat\s+[A-Za-z0-9_$.<>]+\s+\([^\n)]+\.(?:js|ts|mjs|cjs):\d+:\d+\)|Fatal error:[^\n]+in\s+[^\n]+\.php\s+on\s+line\s+\d+|java\.lang\.[A-Za-z]+Exception[\s\S]{0,120}\n\s+at\s+)/i;

function looksLikeHtmlDocument(body = '', contentType = '') {
  const sample = body.trim().slice(0, 260).toLowerCase();
  if (/text\/html/i.test(contentType)) return true;
  return sample.startsWith('<!doctype html') || sample.startsWith('<html') || sample.includes('<head>');
}

function sanitizeEnvPreview(rawBody = '') {
  return rawBody
    .split(/\r?\n/)
    .slice(0, 4)
    .map((line) => {
      const idx = line.indexOf('=');
      if (idx > 0) {
        const k = line.slice(0, idx).trim();
        const v = line.slice(idx + 1).trim();
        if (/(PASS|SECRET|KEY|TOKEN|AUTH)/i.test(k) && v.length > 0) {
          return `${k}=${maskSecretValue(v)}`;
        }
      }
      return line;
    })
    .join(' | ')
    .slice(0, 220);
}

/**
 * OWASP A05: Security Misconfiguration (FR-OWASP-05)
 * 1. Audit 4 HTTP Security Headers utama (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy)
 * 2. Active File Probing anti-SPA Soft-200 (/.env, /.env.local, /.git/config, /backup.sql, /phpinfo.php, /swagger.json) + Directory Listing
 * 3. Deteksi Verbose Stack Trace pada respons error server
 */
export async function runA05SecurityMisconfig({
  targetUrl,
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

  // === 1. AUDIT HTTP SECURITY HEADERS PADA SEMUA ORIGIN ===
  const headerMissingByOrigin = [];

  for (const origin of allOrigins) {
    assertLocalhostOrigin(origin);
    const sampleApi = capturedApis.find((a) => a.origin === origin);
    const probeUrl = sampleApi ? `${origin}${sampleApi.pathname}` : `${origin}/`;

    try {
      const res = await fetch(probeUrl, {
        method: 'GET',
        redirect: 'follow',
        signal: AbortSignal.timeout(4000),
      });

      const missing = [];
      for (const h of REQUIRED_HEADERS) {
        const val = res.headers.get(h.key);
        if (!val || !val.trim()) {
          missing.push(h.label);
        }
      }

      if (missing.length > 0) {
        headerMissingByOrigin.push({ origin, probeUrl, missing });
      }
    } catch {
      // Abaikan jika origin gagal dijangkau
    }
  }

  if (headerMissingByOrigin.length > 0) {
    for (const item of headerMissingByOrigin) {
      emit(
        createFinding({
          rule_code: 'OWASP_A05_SECURITY_HEADERS',
          owasp_category: CATEGORY,
          status_badge: 'PERINGATAN',
          severity: 'MEDIUM',
          check_title: `HTTP Security Headers Belum Lengkap di ${item.origin}`,
          technical_detail: `${item.missing.length} header keamanan utama tidak ditemukan pada respons ${item.probeUrl}: ${item.missing.join(', ')}.`,
          target_origin: item.origin,
          target_url: item.probeUrl,
          evidence_payload: `Header absen: ${item.missing.join(', ')}`,
        })
      );
    }
  } else {
    emit(
      createFinding({
        rule_code: 'OWASP_A05_SECURITY_HEADERS',
        owasp_category: CATEGORY,
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: 'HTTP Security Headers Utama Lengkap',
        technical_detail: `Seluruh ${allOrigins.length} origin lokal mengirim Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, dan Referrer-Policy.`,
        target_origin: primaryOrigin,
        target_url: targetUrl,
      })
    );
  }

  // === 2. ACTIVE FILE PROBING (ANTI-SPA SOFT-200) & DIRECTORY LISTING ===
  const exposedByOrigin = new Map();

  for (const origin of allOrigins) {
    assertLocalhostOrigin(origin);

    // Ambil baseline 404 palsu untuk menyaring SPA fallback index.html (Soft-200)
    let spaFallbackSignature = null;
    try {
      const notFoundRes = await fetch(`${origin}/__vibesec_nonexistent_${Date.now()}`, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(3000),
      });
      if (notFoundRes.status === 200) {
        const nfBody = (await notFoundRes.text().catch(() => '')).slice(0, 500);
        spaFallbackSignature = nfBody;
      }
    } catch {
      // noop
    }

    // Cek Directory Listing pada root origin
    try {
      const rootRes = await fetch(`${origin}/`, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(3000),
      });
      if (rootRes.status === 200) {
        const rootBody = (await rootRes.text().catch(() => '')).slice(0, 4000);
        if (/<title>\s*Index of \//i.test(rootBody) && /(Parent Directory|Last modified)/i.test(rootBody)) {
          if (!exposedByOrigin.has(origin)) exposedByOrigin.set(origin, []);
          exposedByOrigin.get(origin).push({
            path: '/',
            label: 'Directory Listing Aktif (Index of /)',
            url: `${origin}/`,
            preview: 'HTML berisi <title>Index of /</title> dan daftar direktori terbuka.',
          });
        }
      }
    } catch {
      // noop
    }

    // Probing file sensitif terstandarisasi
    for (const probe of SENSITIVE_FILE_PROBES) {
      const probeUrl = `${origin}${probe.path}`;
      assertLocalhostOrigin(probeUrl);

      try {
        const res = await fetch(probeUrl, {
          method: 'GET',
          redirect: 'manual',
          signal: AbortSignal.timeout(3000),
        });
        if (res.status !== 200) continue;

        const ct = res.headers.get('content-type') || '';
        const body = (await res.text().catch(() => '')).slice(0, 8000);
        if (!body.trim()) continue;

        // Tolak SPA Soft-200 yang identik dengan baseline 404
        if (spaFallbackSignature && body.slice(0, 500) === spaFallbackSignature) {
          continue;
        }

        if (probe.validate(body, ct)) {
          if (!exposedByOrigin.has(origin)) exposedByOrigin.set(origin, []);
          exposedByOrigin.get(origin).push({
            path: probe.path,
            label: probe.label,
            url: probeUrl,
            preview: probe.path.includes('.env')
              ? sanitizeEnvPreview(body)
              : body.replace(/\s+/g, ' ').trim().slice(0, 180),
          });
        }
      } catch {
        // noop
      }
    }
  }

  if (exposedByOrigin.size > 0) {
    for (const [origin, items] of exposedByOrigin.entries()) {
      const pathsText = items.map((i) => i.path).join(', ');
      const first = items[0];
      emit(
        createFinding({
          rule_code: 'OWASP_A05_SENSITIVE_FILE_EXPOSED',
          owasp_category: CATEGORY,
          status_badge: 'PERINGATAN',
          severity: 'CRITICAL',
          check_title: `Eksposur File Sensitif (${pathsText}) di ${origin}`,
          technical_detail: `${items.length} file konfigurasi/sensitif dapat diakses langsung via HTTP 200 OK dengan isi valid (bukan SPA fallback): ${items.map((i) => i.label).join('; ')}.`,
          target_origin: origin,
          target_url: first.url,
          evidence_payload: `GET ${first.url} -> HTTP 200 | Cuplikan tersensor: ${first.preview}`,
        })
      );
    }
  } else {
    const backendOrigin = sniffer.getPrimaryBackend()?.origin || primaryOrigin;
    emit(
      createFinding({
        rule_code: 'OWASP_A05_SENSITIVE_FILE_EXPOSED',
        owasp_category: CATEGORY,
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: 'Tidak Ada File Sensitif (/.env, /.git/config) yang Terekspos',
        technical_detail: `Probing aktif pada ${SENSITIVE_FILE_PROBES.length} path file sensitif serta pengecekan Directory Listing di ${allOrigins.length} origin lokal aman (tidak ada file internal yang bocor).`,
        target_origin: backendOrigin,
        target_url: backendOrigin,
      })
    );
  }

  // === 3. DETEKSI VERBOSE STACK TRACE PADA RESPONS SERVER ===
  const traceHit = sniffer
    .getCapturedResponses()
    .find((r) => r.status >= 500 && STACK_TRACE_REGEX.test(r.bodySnippet || ''));

  if (traceHit) {
    const match = (traceHit.bodySnippet || '').match(STACK_TRACE_REGEX);
    emit(
      createFinding({
        rule_code: 'OWASP_A05_VERBOSE_ERROR',
        owasp_category: CATEGORY,
        status_badge: 'PERINGATAN',
        severity: 'MEDIUM',
        check_title: `Kebocoran Stack Trace Teknis di ${traceHit.origin}`,
        technical_detail: `Endpoint ${traceHit.url} mengembalikan HTTP ${traceHit.status} berisi stack trace internal server yang mengekspos struktur file dan library backend.`,
        target_origin: traceHit.origin,
        target_url: traceHit.url,
        evidence_payload: match ? match[0].slice(0, 220) : traceHit.bodySnippet.slice(0, 220),
      })
    );
  }

  return findings;
}
