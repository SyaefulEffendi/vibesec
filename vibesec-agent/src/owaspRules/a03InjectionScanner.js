import { assertLocalhostOrigin, isLocalhostUrl } from '../guards/originGuard.js';
import {
  clearHighlight,
  highlightDomElement,
  updateStatusBanner,
} from '../crawler/boundingBoxOverlay.js';
import { isBlacklistedElement } from '../crawler/domDiffPostAuthCrawler.js';
import { createFinding } from './findingFactory.js';

const CATEGORY = 'A03_INJECTION';

// Canary tag HTML inert tanpa skrip eksekusi — semata menguji apakah output di-escape dengan aman
const SAFE_XSS_CANARY = '"><vibesec-xss-test data-id="1">';

// Karakter delimiter sintaks minimal (non-eksploitasi) untuk mengecek kebocoran error sintaks DB
const SAFE_DB_DELIMITER_PROBE = "'--";

const DB_ERROR_SIGNATURES = [
  { engine: 'MySQL/SQLSTATE', regex: /SQLSTATE\[[0-9A-Z]+\]|You have an error in your SQL syntax/i },
  { engine: 'PostgreSQL', regex: /PostgreSQL.*ERROR|unterminated quoted string at or near/i },
  { engine: 'SQLite', regex: /SQLiteException|SQLITE_ERROR|near ".*": syntax error/i },
  { engine: 'Oracle/MSSQL', regex: /ORA-\d{5}|Unclosed quotation mark after the character string/i },
  { engine: 'Prisma/ORM', regex: /PrismaClientKnownRequestError|Invalid `.*` invocation/i },
  { engine: 'MongoDB/NoSQL', regex: /MongoServerError|CastError:\s*Cast to ObjectId|BSONTypeError/i },
];

function matchDbErrorSignature(text) {
  if (!text || typeof text !== 'string') return null;
  for (const sig of DB_ERROR_SIGNATURES) {
    const m = text.match(sig.regex);
    if (m) {
      return {
        engine: sig.engine,
        matched: m[0].slice(0, 140),
      };
    }
  }
  return null;
}

/**
 * Menguji apakah canary tag <vibesec-xss-test> dirender sebagai elemen DOM nyata
 * (menandakan output tidak di-HTML-escape).
 */
async function hasUnescapedCanaryNode(page) {
  return page
    .evaluate(() => Boolean(document.querySelector('vibesec-xss-test[data-id="1"]')))
    .catch(() => false);
}

/**
 * OWASP A03: Injection (FR-OWASP-03)
 * 1. Safe Reflected & DOM XSS Probing (form input, query URL, location.hash) memakai canary inert tanpa JS
 * 2. Error-Based SQL/NoSQL Injection Check (HTML DOM + Network JSON response)
 */
export async function runA03InjectionScanner({
  pwSession,
  page,
  targetUrl,
  preAuthResult,
  postAuthResult,
  sniffer,
  shouldStop = () => false,
  onFinding,
  onProgress,
}) {
  const findings = [];
  const emit = (finding) => {
    findings.push(finding);
    onFinding?.(finding);
  };

  const primaryOrigin = new URL(targetUrl).origin;
  const xssFindings = [];
  const sqliFindings = [];

  await updateStatusBanner(
    page,
    'Overlay VibeSec: OWASP A03 — safe XSS & input validation',
    'non-destructive canary'
  );

  // Kumpulkan form aman untuk diuji (lewati form login dan elemen blacklist)
  const allForms = [
    ...(preAuthResult?.discoveredForms || []),
    ...(postAuthResult?.postAuthForms || []),
  ].filter((f) => {
    if (!isLocalhostUrl(f.pageUrl)) return false;
    const pathLower = new URL(f.pageUrl).pathname.toLowerCase();
    // Jangan ganggu form login aktif selama uji refleksi agar cookie sesi tidak berubah
    if (/\/(login|signin|masuk)/.test(pathLower)) return false;
    if (isBlacklistedElement({ text: f.selector, id: f.selector, href: f.action })) return false;
    return Array.isArray(f.fields) && f.fields.some((fld) => ['text', 'search', 'email', 'textarea', ''].includes(fld.type));
  });

  // Deduplikasi form berdasarkan pageUrl + selector (maks 5 form agar cepat <= 60 detik)
  const uniqueForms = [];
  const seenFormKeys = new Set();
  for (const f of allForms) {
    const key = `${f.pageUrl}|${f.selector}`;
    if (!seenFormKeys.has(key)) {
      seenFormKeys.add(key);
      uniqueForms.push(f);
    }
    if (uniqueForms.length >= 5) break;
  }

  // === 1. UJI FORM (SAFE XSS CANARY + SAFE DB ERROR DELIMITER) ===
  for (const form of uniqueForms) {
    if (shouldStop()) break;
    assertLocalhostOrigin(form.pageUrl);

    const primaryTextField =
      form.fields.find((fld) => ['text', 'search', 'textarea', ''].includes(fld.type)) ||
      form.fields[0];
    if (!primaryTextField) continue;

    // 1A. Uji Safe XSS Canary pada form
    try {
      await page.goto(form.pageUrl, { waitUntil: 'domcontentloaded', timeout: 8000 });
      await page.waitForTimeout(250);

      const inputEl = await page.$(primaryTextField.selector);
      if (inputEl) {
        await highlightDomElement(page, primaryTextField.selector, {
          label: primaryTextField.selector,
          sublabel: 'A03 Safe XSS Canary',
        });
        onProgress?.({
          currentUrl: form.pageUrl,
          currentElement: primaryTextField.selector,
          activePayload: SAFE_XSS_CANARY,
        });

        await inputEl.fill(SAFE_XSS_CANARY);

        // Isi field wajib lain (misal email/password pada form register) dengan nilai dummy aman
        for (const fld of form.fields) {
          if (fld.selector === primaryTextField.selector) continue;
          const other = await page.$(fld.selector);
          if (!other) continue;
          if (fld.type === 'email') await other.fill('vibesec-test@localhost.invalid').catch(() => {});
          else if (fld.type === 'password') await other.fill('TestPass123!').catch(() => {});
        }

        const submitBtn = await page.$(`${form.selector} button[type="submit"], ${form.selector} input[type="submit"], ${form.selector} button`);
        if (submitBtn) {
          const btnMeta = await submitBtn.evaluate((b) => ({
            tag: b.tagName.toLowerCase(),
            text: (b.innerText || b.textContent || '').trim(),
            className: typeof b.className === 'string' ? b.className : '',
            id: b.id || '',
          }));
          if (!isBlacklistedElement(btnMeta)) {
            await submitBtn.click({ timeout: 2500 }).catch(() => {});
          }
        } else {
          await inputEl.press('Enter').catch(() => {});
        }

        await page.waitForTimeout(350);

        if (await hasUnescapedCanaryNode(page)) {
          xssFindings.push({
            origin: new URL(form.pageUrl).origin,
            url: form.pageUrl,
            selector: primaryTextField.selector,
            vector: 'Form Input',
          });
        }
      }
    } catch {
      // Lanjutkan ke pemeriksaan berikutnya
    }

    // 1B. Uji Error-Based SQL/NoSQL Handling pada form non-register (utamakan search/query)
    if (shouldStop()) break;
    const isSearchOrQueryForm = /search|cari|filter|produk|product|task|tugas|q\b/i.test(
      `${form.pageUrl} ${form.selector} ${primaryTextField.name} ${primaryTextField.id}`
    );

    if (isSearchOrQueryForm) {
      const capturedNetworkDbErrors = [];
      const onProbeResp = async (resp) => {
        try {
          const u = resp.url();
          if (!isLocalhostUrl(u)) return;
          if (!['fetch', 'xhr', 'document'].includes(resp.request().resourceType())) return;
          const body = await resp.text().catch(() => '');
          const hit = matchDbErrorSignature(body);
          if (hit) {
            capturedNetworkDbErrors.push({
              url: u,
              origin: new URL(u).origin,
              status: resp.status(),
              ...hit,
            });
          }
        } catch {
          // noop
        }
      };

      try {
        pwSession?.resetCrashCounter?.();
        page.on('response', onProbeResp);

        await page.goto(form.pageUrl, { waitUntil: 'domcontentloaded', timeout: 8000 });
        await page.waitForTimeout(200);

        const inputEl = await page.$(primaryTextField.selector);
        if (inputEl) {
          await highlightDomElement(page, primaryTextField.selector, {
            label: primaryTextField.selector,
            sublabel: 'A03 Error-Based DB Probe',
          });
          onProgress?.({
            currentUrl: form.pageUrl,
            currentElement: primaryTextField.selector,
            activePayload: SAFE_DB_DELIMITER_PROBE,
          });

          await inputEl.fill(SAFE_DB_DELIMITER_PROBE);
          const submitBtn = await page.$(`${form.selector} button[type="submit"], ${form.selector} button`);
          if (submitBtn) {
            await submitBtn.click({ timeout: 2500 }).catch(() => {});
          } else {
            await inputEl.press('Enter').catch(() => {});
          }
          await page.waitForTimeout(450);

          // Cek respons Network JSON lebih dulu (menangkap origin backend :5000 secara tepat!)
          if (capturedNetworkDbErrors.length > 0) {
            const firstErr = capturedNetworkDbErrors[0];
            sqliFindings.push({
              origin: firstErr.origin,
              url: firstErr.url.split('?')[0],
              selector: primaryTextField.selector,
              status: firstErr.status,
              engine: firstErr.engine,
              matched: firstErr.matched,
            });
          } else {
            // Cek juga HTML DOM bila error database dirender langsung ke halaman
            const domText = await page.evaluate(() => (document.body?.innerText || '').slice(0, 4000)).catch(() => '');
            const domHit = matchDbErrorSignature(domText);
            if (domHit) {
              sqliFindings.push({
                origin: new URL(form.pageUrl).origin,
                url: form.pageUrl,
                selector: primaryTextField.selector,
                status: 200,
                engine: domHit.engine,
                matched: domHit.matched,
              });
            }
          }
        }
      } catch {
        // noop
      } finally {
        page.off('response', onProbeResp);
        pwSession?.resetCrashCounter?.();
      }
    }
  }

  // === 2. UJI DOM XSS VIA LOCATION.HASH ===
  if (!shouldStop() && xssFindings.length === 0) {
    try {
      const hashTestUrl = `${primaryOrigin}/#${encodeURIComponent(SAFE_XSS_CANARY)}`;
      assertLocalhostOrigin(hashTestUrl);
      await page.goto(hashTestUrl, { waitUntil: 'domcontentloaded', timeout: 8000 });
      await page.waitForTimeout(300);
      if (await hasUnescapedCanaryNode(page)) {
        xssFindings.push({
          origin: primaryOrigin,
          url: `${primaryOrigin}/#<canary>`,
          selector: 'window.location.hash',
          vector: 'DOM Hash Fragment',
        });
      }
    } catch {
      // noop
    }
  }

  // === 3. UJI QUERY PARAMETER API LANGSUNG UNTUK SQL/NOSQL ERROR (BILA BELUM DITEMUKAN) ===
  if (!shouldStop() && sqliFindings.length === 0) {
    const queryEndpoints = sniffer
      .getCapturedApiEndpoints()
      .filter((ep) => ep.method === 'GET' && isLocalhostUrl(ep.url) && /search|cari|filter|query|product|item/i.test(ep.pathname))
      .slice(0, 3);

    for (const ep of queryEndpoints) {
      const probeUrl = `${ep.origin}${ep.pathname}?q=${encodeURIComponent(SAFE_DB_DELIMITER_PROBE)}`;
      assertLocalhostOrigin(probeUrl);
      try {
        const res = await fetch(probeUrl, {
          method: 'GET',
          signal: AbortSignal.timeout(4000),
        });
        const body = await res.text().catch(() => '');
        const hit = matchDbErrorSignature(body);
        if (hit) {
          sqliFindings.push({
            origin: ep.origin,
            url: `${ep.origin}${ep.pathname}`,
            selector: 'query:q',
            status: res.status,
            engine: hit.engine,
            matched: hit.matched,
          });
          break;
        }
      } catch {
        // noop
      }
    }
  }

  await clearHighlight(page);

  // === EMIT HASIL OWASP A03 ===
  if (xssFindings.length > 0) {
    const first = xssFindings[0];
    const vectorsSummary = xssFindings.map((x) => `${x.vector} (${x.selector} di ${new URL(x.url.split('#')[0]).pathname})`).join('; ');
    emit(
      createFinding({
        rule_code: 'OWASP_A03_XSS_REFLECTED_DOM',
        owasp_category: CATEGORY,
        status_badge: 'PERINGATAN',
        severity: 'HIGH',
        check_title: `Potensi Reflected / DOM XSS (${first.selector})`,
        technical_detail: `Payload canary HTML inert dirender langsung menjadi elemen DOM aktif <vibesec-xss-test> tanpa HTML escaping pada ${xssFindings.length} titik input: ${vectorsSummary}.`,
        target_origin: first.origin,
        target_url: first.url,
        element_selector: first.selector,
        evidence_payload: `Canary ${SAFE_XSS_CANARY} terdeteksi dirender sebagai elemen DOM nyata di ${first.url}`,
      })
    );
  } else {
    emit(
      createFinding({
        rule_code: 'OWASP_A03_XSS_REFLECTED_DOM',
        owasp_category: CATEGORY,
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: 'Perlindungan Output Escaping (Anti-XSS)',
        technical_detail: `Pengujian canary HTML inert pada ${uniqueForms.length} form dan location.hash berhasil di-escape sebagai teks biasa (tidak ada tag HTML aktif yang dirender).`,
        target_origin: primaryOrigin,
        target_url: targetUrl,
      })
    );
  }

  if (sqliFindings.length > 0) {
    const first = sqliFindings[0];
    emit(
      createFinding({
        rule_code: 'OWASP_A03_SQLI_ERROR_BASED',
        owasp_category: CATEGORY,
        status_badge: 'PERINGATAN',
        severity: 'CRITICAL',
        check_title: `Error-Based SQL / NoSQL Injection (${first.engine})`,
        technical_detail: `Saat menerima karakter delimiter sintaks, endpoint ${first.url} mengembalikan HTTP ${first.status} dengan pesan error mentah ${first.engine}, menandakan kueri belum menggunakan parameterized query.`,
        target_origin: first.origin,
        target_url: first.url,
        element_selector: first.selector,
        evidence_payload: `Probe "${SAFE_DB_DELIMITER_PROBE}" -> HTTP ${first.status}: ${first.matched}`,
      })
    );
  } else {
    const backendOrigin = sniffer.getPrimaryBackend()?.origin || primaryOrigin;
    emit(
      createFinding({
        rule_code: 'OWASP_A03_SQLI_ERROR_BASED',
        owasp_category: CATEGORY,
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: 'Validasi Kueri Database (Anti Error-Based SQL/NoSQLi)',
        technical_detail: 'Tidak ditemukan kebocoran pesan error sintaks SQL/NoSQL pada respons HTML maupun JSON API saat form dan endpoint pencarian diuji.',
        target_origin: backendOrigin,
        target_url: backendOrigin,
      })
    );
  }

  return findings;
}
