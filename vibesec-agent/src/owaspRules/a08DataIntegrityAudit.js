import { isLocalhostUrl } from '../guards/originGuard.js';
import { createFinding } from './findingFactory.js';

const CATEGORY = 'A08_DATA_INTEGRITY_FAILURES';

// Penyedia font CSS dinamis yang respons-nya berubah per User-Agent sehingga secara teknis tidak mendukung hash SRI statis
const DYNAMIC_FONT_CSS_HOSTS = new Set([
  'fonts.googleapis.com',
  'fonts.gstatic.com',
  'use.typekit.net',
  'rsms.me',
]);

const VALID_SRI_REGEX = /\bsha(?:256|384|512)-[A-Za-z0-9+/]{32,}={0,2}\b/;

// Tanda tangan objek serialisasi mentah pada cookie/storage (PHP Object, Java ObjectInputStream, Python Pickle)
const SERIALIZED_OBJECT_PATTERNS = [
  { kind: 'PHP Serialized Object', regex: /(?:^|[^A-Za-z0-9_])O:\d+:"[A-Za-z_\\][A-Za-z0-9_\\]*":\d+:\{/ },
  { kind: 'Java Serialized Stream (Base64)', regex: /\brO0AB[A-Za-z0-9+/=]{10,}/ },
  { kind: 'Python Pickle Payload (Base64)', regex: /\bgASV[A-Za-z0-9+/=_-]{10,}/ },
];

function isExternalAssetUrl(rawUrl, primaryOrigin) {
  if (!rawUrl || typeof rawUrl !== 'string') return false;
  const trimmed = rawUrl.trim();
  if (!/^https?:\/\//i.test(trimmed)) return false;
  if (isLocalhostUrl(trimmed)) return false;
  try {
    return new URL(trimmed).origin !== primaryOrigin;
  } catch {
    return false;
  }
}

function getHostnameSafe(rawUrl) {
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return '';
  }
}

/**
 * OWASP A08:2025 — Software or Data Integrity Failures (DAST Runtime)
 * 1. Audit Subresource Integrity (SRI integrity="sha256/384/512-...") pada <script> & <link rel="stylesheet"> eksternal
 * 2. Deteksi skrip eksternal lewat HTTP tidak terenkripsi (http://...)
 * 3. Deteksi objek serialisasi tidak tepercaya di cookie / localStorage / sessionStorage
 */
export async function runA08DataIntegrityAudit({
  pwSession,
  page,
  targetUrl,
  onFinding,
}) {
  const findings = [];
  const emit = (finding) => {
    findings.push(finding);
    onFinding?.(finding);
  };

  const primaryOrigin = new URL(targetUrl).origin;
  const httpScripts = [];
  const missingSriAssets = [];
  const serializedHits = [];

  try {
    const domSnapshot = await page.evaluate(() => {
      const scripts = Array.from(document.querySelectorAll('script[src]')).map((el) => ({
        tag: 'script',
        url: el.getAttribute('src') || el.src || '',
        integrity: (el.getAttribute('integrity') || '').trim(),
        crossOrigin: (el.getAttribute('crossorigin') || '').trim(),
      }));

      const styles = Array.from(document.querySelectorAll('link[rel~="stylesheet"][href]')).map(
        (el) => ({
          tag: 'link[stylesheet]',
          url: el.getAttribute('href') || el.href || '',
          integrity: (el.getAttribute('integrity') || '').trim(),
          crossOrigin: (el.getAttribute('crossorigin') || '').trim(),
        })
      );

      const storageItems = [];
      try {
        for (let i = 0; i < window.localStorage.length; i += 1) {
          const k = window.localStorage.key(i);
          if (k) storageItems.push({ store: 'localStorage', key: k, value: String(window.localStorage.getItem(k) || '').slice(0, 600) });
        }
      } catch {
        // ignore
      }
      try {
        for (let i = 0; i < window.sessionStorage.length; i += 1) {
          const k = window.sessionStorage.key(i);
          if (k) storageItems.push({ store: 'sessionStorage', key: k, value: String(window.sessionStorage.getItem(k) || '').slice(0, 600) });
        }
      } catch {
        // ignore
      }

      return { scripts, styles, storageItems, currentUrl: window.location.href };
    });

    const seenAssetUrls = new Set();
    for (const asset of [...(domSnapshot.scripts || []), ...(domSnapshot.styles || [])]) {
      if (!isExternalAssetUrl(asset.url, primaryOrigin)) continue;
      if (seenAssetUrls.has(asset.url)) continue;
      seenAssetUrls.add(asset.url);

      const host = getHostnameSafe(asset.url);

      if (asset.tag === 'script' && /^http:\/\//i.test(asset.url)) {
        httpScripts.push(asset);
        continue;
      }

      if (asset.tag === 'link[stylesheet]' && DYNAMIC_FONT_CSS_HOSTS.has(host)) {
        continue;
      }

      if (!VALID_SRI_REGEX.test(asset.integrity)) {
        missingSriAssets.push(asset);
      }
    }

    // Periksa tanda tangan serialisasi objek pada Web Storage
    for (const entry of domSnapshot.storageItems || []) {
      const decoded = (() => {
        try {
          return decodeURIComponent(entry.value);
        } catch {
          return entry.value;
        }
      })();
      for (const pat of SERIALIZED_OBJECT_PATTERNS) {
        if (pat.regex.test(entry.value) || pat.regex.test(decoded)) {
          serializedHits.push({
            location: `${entry.store}["${entry.key}"]`,
            kind: pat.kind,
          });
          break;
        }
      }
    }

    // Periksa juga nilai cookie di browser context
    if (pwSession?.context) {
      const cookies = await pwSession.context.cookies().catch(() => []);
      for (const ck of cookies) {
        const val = String(ck.value || '');
        const decoded = (() => {
          try {
            return decodeURIComponent(val);
          } catch {
            return val;
          }
        })();
        for (const pat of SERIALIZED_OBJECT_PATTERNS) {
          if (pat.regex.test(val) || pat.regex.test(decoded)) {
            serializedHits.push({
              location: `Cookie "${ck.name}"`,
              kind: pat.kind,
            });
            break;
          }
        }
      }
    }
  } catch {
    // Abaikan jika halaman target tidak tersedia
  }

  if (httpScripts.length > 0) {
    const first = httpScripts[0];
    emit(
      createFinding({
        rule_code: 'OWASP_A08_INSECURE_REMOTE_SCRIPT',
        owasp_category: CATEGORY,
        status_badge: 'PERINGATAN',
        severity: 'HIGH',
        check_title: `Skrip Eksternal Dimuat Lewat HTTP Tanpa Enkripsi (${getHostnameSafe(first.url)})`,
        technical_detail: `Ditemukan ${httpScripts.length} tag <script> eksternal yang dimuat melalui protokol HTTP biasa (${first.url}). Lalu lintas skrip dapat dicegat dan dimodifikasi di tengah jalan (MITM).`,
        target_origin: primaryOrigin,
        target_url: targetUrl,
        element_selector: `script[src="${first.url.slice(0, 120)}"]`,
        evidence_payload: httpScripts.slice(0, 3).map((s) => s.url).join(' | '),
      })
    );
  }

  if (missingSriAssets.length > 0) {
    const first = missingSriAssets[0];
    emit(
      createFinding({
        rule_code: 'OWASP_A08_MISSING_SRI',
        owasp_category: CATEGORY,
        status_badge: 'PERINGATAN',
        severity: 'MEDIUM',
        check_title: `Aset CDN Eksternal Tanpa Subresource Integrity (SRI) (${missingSriAssets.length} aset)`,
        technical_detail: `Ditemukan ${missingSriAssets.length} tag ${first.tag} dari CDN eksternal tanpa atribut integrity="sha384-...". Jika CDN disusupi, skrip/gaya berbahaya akan ikut dieksekusi oleh browser pengguna.`,
        target_origin: primaryOrigin,
        target_url: targetUrl,
        element_selector: `${first.tag} -> ${first.url.slice(0, 120)}`,
        evidence_payload: missingSriAssets
          .slice(0, 4)
          .map((a) => `${a.tag}: ${a.url} (integrity: ${a.integrity || 'kosong'})`)
          .join(' | '),
      })
    );
  }

  if (serializedHits.length > 0) {
    const first = serializedHits[0];
    emit(
      createFinding({
        rule_code: 'OWASP_A08_UNTRUSTED_SERIALIZED_DATA',
        owasp_category: CATEGORY,
        status_badge: 'PERINGATAN',
        severity: 'HIGH',
        check_title: `Objek Serialisasi Mentah Terdeteksi di Klien (${first.kind})`,
        technical_detail: `Ditemukan payload ${first.kind} tersimpan di ${first.location}. Data serialisasi yang dapat dimodifikasi pengguna berisiko memicu Insecure Deserialization / RCE di server.`,
        target_origin: primaryOrigin,
        target_url: targetUrl,
        evidence_payload: serializedHits.slice(0, 3).map((h) => `${h.location} (${h.kind})`).join(' | '),
      })
    );
  }

  if (httpScripts.length === 0 && missingSriAssets.length === 0 && serializedHits.length === 0) {
    emit(
      createFinding({
        rule_code: 'OWASP_A08_SUBRESOURCE_INTEGRITY',
        owasp_category: CATEGORY,
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: 'Integritas Aset Eksternal (SRI) & Data Klien Aman (OWASP A08:2025)',
        technical_detail:
          'Tidak ditemukan skrip/stylesheet CDN eksternal tanpa hash Subresource Integrity (SRI), skrip eksternal HTTP biasa, maupun payload serialisasi tidak tepercaya di penyimpanan browser.',
        target_origin: primaryOrigin,
        target_url: targetUrl,
      })
    );
  }

  return findings;
}
