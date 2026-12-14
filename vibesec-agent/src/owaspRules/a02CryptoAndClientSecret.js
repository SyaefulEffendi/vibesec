import { maskSecretValue } from '../utils/secretMasker.js';
import { createFinding } from './findingFactory.js';

const CATEGORY = 'A02_CRYPTOGRAPHIC_FAILURES';
const ENTROPY_THRESHOLD = 4.5;

const VENDOR_SCRIPT_EXCLUSIONS = /\/(node_modules|@vite|@react-refresh|@fs\/.*node_modules)\b/i;

const KNOWN_SECRET_PATTERNS = [
  { name: 'Google / Firebase API Key', regex: /\bAIza[0-9A-Za-z_-]{25,}\b/g },
  { name: 'OpenAI / Stripe Secret Key', regex: /\b(?:sk_live_|sk_test_|sk-proj-|sk-)[0-9A-Za-z_-]{20,}\b/g },
  { name: 'GitHub Personal Access Token', regex: /\b(?:ghp_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,})\b/g },
  { name: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'Slack API Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{15,}\b/g },
  { name: 'Hardcoded JWT Token', regex: /\beyJ[0-9A-Za-z_-]{15,}\.eyJ[0-9A-Za-z_-]{15,}\.[0-9A-Za-z_-]{15,}\b/g },
];

// Regex kontekstual untuk mendeteksi variabel secret berentropi tinggi: const api_key = "..."
const CONTEXTUAL_SECRET_ASSIGN_REGEX =
  /(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key|jwt[_-]?secret|bearer[_-]?token)\s*[:=]\s*['"`]([A-Za-z0-9+/=_-]{20,160})['"`]/gi;

const SENSITIVE_STORAGE_KEY_REGEX =
  /(api[_-]?key|secret|private[_-]?key|access[_-]?key|client[_-]?secret|aws[_-]?key|openai|gemini|stripe)/i;

const SENSITIVE_QUERY_PARAM_REGEX =
  /^(token|access_token|refresh_token|api_key|apikey|secret|password|passwd|pwd|auth_token|jwt|session_id|sid|reset_token)$/i;

/**
 * Menghitung Shannon Entropy H(X) = -Σ p(x) log2 p(x)
 * sesuai spesifikasi FR-OWASP-02 PRD v2.1.0.
 */
export function calculateShannonEntropy(str) {
  if (!str || typeof str !== 'string' || str.length === 0) return 0;
  const freq = new Map();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

function isLikelyBenignNoise(candidate) {
  if (!candidate || candidate.length < 16) return true;
  if (/^(https?:\/\/|data:|\/src\/|\/assets\/|localhost|127\.0\.0\.1)/i.test(candidate)) return true;
  if (/^[0-9a-f]{32,64}$/i.test(candidate) && candidate.length === 32) return false; // bisa berupa API key hex
  if (/^(true|false|null|undefined|application\/|text\/|Bearer\s*)$/i.test(candidate)) return true;
  return false;
}

function scanTextForSecrets(text, sourceLabel) {
  const hits = [];
  const seenMasked = new Set();

  if (!text || typeof text !== 'string') return hits;

  // 1. Cek pola prefix API Key/Token yang dikenal
  for (const { name, regex } of KNOWN_SECRET_PATTERNS) {
    regex.lastIndex = 0;
    let match;
    while ((match = regex.exec(text)) !== null) {
      const raw = match[0];
      const masked = maskSecretValue(raw);
      const dedupeKey = `${sourceLabel}:${masked}`;
      if (!seenMasked.has(dedupeKey)) {
        seenMasked.add(dedupeKey);
        hits.push({
          kind: name,
          source: sourceLabel,
          masked,
          entropy: calculateShannonEntropy(raw),
          method: 'PREFIX_REGEX',
        });
      }
      if (hits.length >= 6) break;
    }
  }

  // 2. Cek Contextual Shannon Entropy H(X) > 4.5 pada assignment kunci sensitif
  CONTEXTUAL_SECRET_ASSIGN_REGEX.lastIndex = 0;
  let ctxMatch;
  while ((ctxMatch = CONTEXTUAL_SECRET_ASSIGN_REGEX.exec(text)) !== null) {
    const raw = ctxMatch[1];
    if (isLikelyBenignNoise(raw)) continue;
    const entropy = calculateShannonEntropy(raw);
    if (entropy > ENTROPY_THRESHOLD) {
      const masked = maskSecretValue(raw);
      const dedupeKey = `${sourceLabel}:${masked}`;
      if (!seenMasked.has(dedupeKey)) {
        seenMasked.add(dedupeKey);
        hits.push({
          kind: 'High-Entropy Client Secret',
          source: sourceLabel,
          masked,
          entropy,
          method: 'SHANNON_ENTROPY',
        });
      }
    }
    if (hits.length >= 8) break;
  }

  return hits;
}

function maskUrlSensitiveParams(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    const leakedParams = [];
    for (const [key, val] of parsed.searchParams.entries()) {
      if (SENSITIVE_QUERY_PARAM_REGEX.test(key) && val && val.trim().length >= 6) {
        const masked = maskSecretValue(val);
        leakedParams.push({ key, masked });
        parsed.searchParams.set(key, masked);
      }
    }
    return {
      maskedUrl: parsed.toString(),
      leakedParams,
    };
  } catch {
    return { maskedUrl: rawUrl, leakedParams: [] };
  }
}

/**
 * OWASP A02: Cryptographic Failures & Client Secret Exposure (FR-OWASP-02)
 * 1. Deteksi API Key / Secret di bundel JS & localStorage/sessionStorage (Prefix Regex + Contextual Shannon Entropy H(X) > 4.5 + sensor wajib!)
 * 2. Deteksi parameter sensitif (?token=, ?password=, ?api_key=) pada query URL GET
 * 3. Audit HSTS (Strict-Transport-Security) — selalu INFO pada http://localhost
 */
export async function runA02CryptoAndClientSecret({
  page,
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
  const secretHits = [];

  // === 1A. SCAN BUNDEL JAVASCRIPT APLIKASI ===
  const scriptsMap = sniffer.getCapturedScripts();
  for (const [scriptUrl, scriptBody] of scriptsMap.entries()) {
    if (VENDOR_SCRIPT_EXCLUSIONS.test(scriptUrl)) continue;
    let shortPath = scriptUrl;
    try {
      shortPath = new URL(scriptUrl).pathname;
    } catch {
      // keep raw
    }
    const found = scanTextForSecrets(scriptBody, `JS bundle ${shortPath}`);
    for (const f of found) {
      secretHits.push({ ...f, url: scriptUrl });
    }
  }

  // === 1B. SCAN INLINE SCRIPT & WEB STORAGE (localStorage / sessionStorage) ===
  try {
    const clientStorageDump = await page.evaluate(() => {
      const storageItems = [];
      try {
        for (let i = 0; i < window.localStorage.length; i += 1) {
          const k = window.localStorage.key(i);
          if (k) storageItems.push({ store: 'localStorage', key: k, value: String(window.localStorage.getItem(k) || '') });
        }
      } catch {
        // noop
      }
      try {
        for (let i = 0; i < window.sessionStorage.length; i += 1) {
          const k = window.sessionStorage.key(i);
          if (k) storageItems.push({ store: 'sessionStorage', key: k, value: String(window.sessionStorage.getItem(k) || '') });
        }
      } catch {
        // noop
      }

      const inlineScripts = [];
      document.querySelectorAll('script:not([src])').forEach((s, idx) => {
        if (s.closest('[data-vibesec-ignore="true"]')) return;
        const txt = (s.textContent || '').trim();
        if (txt.length > 0 && txt.length < 50_000) {
          inlineScripts.push({ idx, txt });
        }
      });

      return { storageItems, inlineScripts };
    });

    for (const item of clientStorageDump.storageItems) {
      // Cek pola regex langsung pada value
      const regexHits = scanTextForSecrets(item.value, `${item.store}["${item.key}"]`);
      if (regexHits.length > 0) {
        for (const h of regexHits) {
          secretHits.push({ ...h, url: targetUrl });
        }
        continue;
      }

      // Cek contextual entropy pada key sensitif di storage
      if (
        SENSITIVE_STORAGE_KEY_REGEX.test(item.key) &&
        !isLikelyBenignNoise(item.value)
      ) {
        const entropy = calculateShannonEntropy(item.value);
        if (entropy > ENTROPY_THRESHOLD) {
          secretHits.push({
            kind: 'Web Storage High-Entropy Secret',
            source: `${item.store}["${item.key}"]`,
            masked: maskSecretValue(item.value),
            entropy,
            method: 'SHANNON_ENTROPY',
            url: targetUrl,
          });
        }
      }
    }

    for (const inline of clientStorageDump.inlineScripts) {
      const found = scanTextForSecrets(inline.txt, `inline <script>#${inline.idx + 1}`);
      for (const f of found) {
        secretHits.push({ ...f, url: targetUrl });
      }
    }
  } catch {
    // Halaman mungkin tertutup atau sedang berpindah
  }

  // Deduplikasi temuan secret berdasarkan nilai tersensor (agar key yang sama di JS + localStorage jadi 1 temuan rapi)
  const uniqueSecrets = new Map();
  for (const hit of secretHits) {
    if (!uniqueSecrets.has(hit.masked)) {
      uniqueSecrets.set(hit.masked, { ...hit, sources: [hit.source] });
    } else {
      const existing = uniqueSecrets.get(hit.masked);
      if (!existing.sources.includes(hit.source)) existing.sources.push(hit.source);
    }
  }

  if (uniqueSecrets.size > 0) {
    const first = Array.from(uniqueSecrets.values())[0];
    const summaryEvidence = Array.from(uniqueSecrets.values())
      .map((s) => `${s.kind} "${s.masked}" (H=${s.entropy}, lokasi: ${s.sources.join(' & ')})`)
      .join('; ');

    emit(
      createFinding({
        rule_code: 'OWASP_A02_CLIENT_SECRET_LEAK',
        owasp_category: CATEGORY,
        status_badge: 'PERINGATAN',
        severity: 'CRITICAL',
        check_title: `Kebocoran API Key / Secret di Sisi Browser (${first.masked})`,
        technical_detail: `Terdeteksi ${uniqueSecrets.size} kunci rahasia tersimpan di sisi klien browser (${first.sources.join(', ')}). Nilai telah disensor otomatis sebelum dikirim ke server.`,
        target_origin: primaryOrigin,
        target_url: first.url || targetUrl,
        evidence_payload: summaryEvidence,
      })
    );
  } else {
    emit(
      createFinding({
        rule_code: 'OWASP_A02_CLIENT_SECRET_LEAK',
        owasp_category: CATEGORY,
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: 'Tidak Ada API Key / Secret Bocor di Bundel JS & Storage',
        technical_detail: `Pemindaian pola kunci rahasia dan Shannon Entropy (H > ${ENTROPY_THRESHOLD}) pada bundel JS aplikasi serta localStorage/sessionStorage tidak menemukan kebocoran.`,
        target_origin: primaryOrigin,
        target_url: targetUrl,
      })
    );
  }

  // === 2. SECRET DI QUERY STRING URL (GET) ===
  const allCandidateUrls = new Set([
    ...(preAuthResult?.discoveredQueryUrls || []),
    ...(preAuthResult?.visitedUrls || []),
    ...(postAuthResult?.privatePageUrls || []),
    ...sniffer.getCapturedQueryUrls(),
  ]);

  const urlSecretHits = [];
  const seenMaskedUrl = new Set();

  for (const rawUrl of allCandidateUrls) {
    const { maskedUrl, leakedParams } = maskUrlSensitiveParams(rawUrl);
    if (leakedParams.length > 0 && !seenMaskedUrl.has(maskedUrl)) {
      seenMaskedUrl.add(maskedUrl);
      urlSecretHits.push({ maskedUrl, leakedParams });
    }
  }

  if (urlSecretHits.length > 0) {
    const primaryHit = urlSecretHits[0];
    const paramsList = primaryHit.leakedParams.map((p) => `${p.key}=${p.masked}`).join(', ');
    emit(
      createFinding({
        rule_code: 'OWASP_A02_SECRET_IN_URL',
        owasp_category: CATEGORY,
        status_badge: 'PERINGATAN',
        severity: 'HIGH',
        check_title: 'Token / Parameter Sensitif Dikirim Melalui Query URL',
        technical_detail: `Ditemukan parameter rahasia pada query string URL GET (${paramsList}). Parameter URL mudah tersimpan di browser history, server access log, dan Referer header.`,
        target_origin: new URL(primaryHit.maskedUrl).origin,
        target_url: primaryHit.maskedUrl,
        evidence_payload: `URL tersensor: ${primaryHit.maskedUrl}`,
      })
    );
  } else {
    emit(
      createFinding({
        rule_code: 'OWASP_A02_SECRET_IN_URL',
        owasp_category: CATEGORY,
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: 'Tidak Ada Token atau Password pada Query String URL',
        technical_detail: 'Seluruh URL dan request jaringan yang teramati tidak mengirim token, password, atau API key melalui query string GET.',
        target_origin: primaryOrigin,
        target_url: targetUrl,
      })
    );
  }

  // === 3. HSTS HEADER AUDIT (Selalu INFO pada http://localhost, tidak mengurangi skor) ===
  const capturedDocs = sniffer.getCapturedResponses();
  const hasHsts = capturedDocs.some((r) => Boolean(r.headers?.['strict-transport-security']));
  const isHttpLocal = targetUrl.startsWith('http://');

  if (!hasHsts) {
    emit(
      createFinding({
        rule_code: 'OWASP_A02_HSTS_MISSING',
        owasp_category: CATEGORY,
        status_badge: isHttpLocal ? 'INFO' : 'PERINGATAN',
        severity: isHttpLocal ? 'LOW' : 'MEDIUM',
        check_title: isHttpLocal
          ? 'Header HSTS Belum Aktif (Catatan Produksi HTTPS)'
          : 'Header Strict-Transport-Security (HSTS) Tidak Ditemukan',
        technical_detail: isHttpLocal
          ? 'Header Strict-Transport-Security belum dikirim pada http://localhost. Hal ini wajar saat pengembangan lokal (status INFO, tidak mengurangi skor), namun wajib diaktifkan saat deploy HTTPS.'
          : 'Server HTTPS tidak mengirim header Strict-Transport-Security (HSTS).',
        target_origin: primaryOrigin,
        target_url: targetUrl,
        evidence_payload: 'Strict-Transport-Security: <tidak ditemukan>',
      })
    );
  }

  return findings;
}
