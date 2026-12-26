import { isLocalhostUrl } from '../guards/originGuard.js';

/**
 * Backend Port Sniffer & Network Response Collector (FR-DAST-05):
 * Menyadap seluruh request XHR/fetch/document/script via Playwright untuk:
 * 1. Mendeteksi otomatis port Backend API lokal lain (misal :5000 / :8000 dari FE :3000)
 * 2. Mencatat endpoint API privat yang dipanggil setelah login (untuk uji Bypass A01)
 * 3. Mengumpulkan response headers, script JS bundles (A02), dan JSON error bodies (A03)
 */
export function attachBackendPortSniffer(page, primaryTargetUrl, { onBackendDetected } = {}) {
  const primaryOrigin = new URL(primaryTargetUrl).origin;
  const primaryPort = Number(
    new URL(primaryTargetUrl).port || (primaryOrigin.startsWith('https') ? 443 : 80)
  );

  const detectedBackends = new Map(); // origin -> { origin, port, sampleEndpoints: Set }
  const capturedResponses = [];
  const capturedScripts = new Map(); // url -> body text (truncated max 200KB)
  const capturedApiEndpoints = new Map(); // "METHOD url" -> metadata
  const capturedQueryUrls = new Set();
  const capturedSetCookies = []; // { url, origin, pathname, header }
  const capturedConsoleLogs = []; // { type, text, url, phase }

  let currentPhase = 'PRE_AUTH';

  // Tangkap pesan console browser untuk audit OWASP A09:2025 (kebocoran secret/password di console.log)
  page.on('console', (msg) => {
    try {
      if (capturedConsoleLogs.length >= 120) return;
      const text = String(msg.text() || '').trim();
      if (!text) return;
      capturedConsoleLogs.push({
        type: msg.type(),
        text: text.slice(0, 800),
        url: page.url() || primaryTargetUrl,
        phase: currentPhase,
      });
    } catch {
      // Abaikan pesan console yang tidak dapat dibaca
    }
  });

  page.on('response', async (response) => {
    try {
      const req = response.request();
      const url = response.url();
      if (!isLocalhostUrl(url)) return;

      const parsed = new URL(url);
      const origin = parsed.origin;
      const port = Number(parsed.port || (parsed.protocol === 'https:' ? 443 : 80));
      const resourceType = req.resourceType();
      const headers = response.headers();
      const status = response.status();

      // Tangkap raw Set-Cookie headers via headersArray() agar flag HttpOnly/SameSite/Secure terbaca utuh
      const allHeaderPairs = await response.headersArray().catch(() => []);
      for (const pair of allHeaderPairs) {
        if (pair.name.toLowerCase() === 'set-cookie' && pair.value) {
          capturedSetCookies.push({
            url,
            origin,
            pathname: parsed.pathname,
            header: pair.value,
          });
        }
      }

      if (parsed.search && parsed.search.length > 1) {
        capturedQueryUrls.add(url);
      }

      // 1. Deteksi port Backend API lokal yang berbeda dari port Frontend utama
      if (port !== primaryPort) {
        let entry = detectedBackends.get(origin);
        const isNew = !entry;
        if (!entry) {
          entry = { origin, port, sampleEndpoints: new Set() };
          detectedBackends.set(origin, entry);
        }
        entry.sampleEndpoints.add(`${req.method()} ${parsed.pathname}`);
        if (isNew) {
          onBackendDetected?.({ origin, port, firstUrl: url });
        }
      }

      // 2. Simpan metadata respons dokumen & API
      if (['document', 'fetch', 'xhr'].includes(resourceType)) {
        let bodySnippet = '';
        const contentType = headers['content-type'] || '';
        if (/json|text|html/i.test(contentType)) {
          const text = await response.text().catch(() => '');
          bodySnippet = text.slice(0, 4000);
        }

        const record = {
          phase: currentPhase,
          method: req.method(),
          url,
          origin,
          port,
          pathname: parsed.pathname,
          status,
          resourceType,
          headers,
          requestHeaders: req.headers(),
          bodySnippet,
        };
        capturedResponses.push(record);

        if (resourceType === 'fetch' || resourceType === 'xhr') {
          const key = `${req.method()} ${origin}${parsed.pathname}`;
          capturedApiEndpoints.set(key, record);
        }
      }

      // 3. Simpan bundel JS untuk analisis OWASP A02 (Client Secret Exposure)
      if (resourceType === 'script' || /javascript/i.test(headers['content-type'] || '')) {
        if (!capturedScripts.has(url) && capturedScripts.size < 40) {
          const jsText = await response.text().catch(() => '');
          if (jsText) {
            capturedScripts.set(url, jsText.slice(0, 200_000));
          }
        }
      }
    } catch {
      // Abaikan response yang body-nya sudah dibuang saat navigasi cepat
    }
  });

  return {
    setPhase(phase) {
      currentPhase = phase;
    },
    getDetectedBackends() {
      return Array.from(detectedBackends.values()).map((b) => ({
        origin: b.origin,
        port: b.port,
        sampleEndpoints: Array.from(b.sampleEndpoints),
      }));
    },
    getPrimaryBackend() {
      const all = this.getDetectedBackends();
      return all.length > 0 ? all[0] : null;
    },
    getAllOrigins() {
      const set = new Set([primaryOrigin]);
      for (const b of detectedBackends.keys()) set.add(b);
      return Array.from(set);
    },
    getCapturedResponses() {
      return capturedResponses;
    },
    getCapturedScripts() {
      return capturedScripts;
    },
    getCapturedApiEndpoints() {
      return Array.from(capturedApiEndpoints.values());
    },
    getCapturedQueryUrls() {
      return Array.from(capturedQueryUrls);
    },
    getCapturedSetCookies() {
      return capturedSetCookies;
    },
    getCapturedConsoleLogs() {
      return capturedConsoleLogs;
    },
  };
}
