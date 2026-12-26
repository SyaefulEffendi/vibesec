import { maskSecretValue } from '../utils/secretMasker.js';
import { createFinding } from './findingFactory.js';

const CATEGORY = 'A09_LOGGING_ALERTING_FAILURES';

const CONSOLE_SECRET_PATTERNS = [
  { kind: 'Google / Firebase API Key', regex: /\bAIza[0-9A-Za-z_-]{20,}\b/g },
  { kind: 'Stripe / OpenAI Secret Key', regex: /\b(?:sk_live_|sk_test_|sk-proj-|sk-)[0-9A-Za-z_-]{18,}\b/g },
  { kind: 'GitHub Token', regex: /\b(?:ghp_[0-9A-Za-z]{25,}|github_pat_[0-9A-Za-z_]{25,})\b/g },
  { kind: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { kind: 'JWT Token', regex: /\beyJ[0-9A-Za-z_-]{15,}\.eyJ[0-9A-Za-z_-]{15,}\.[0-9A-Za-z_-]{15,}\b/g },
  { kind: 'Bearer Authorization Header', regex: /\bBearer\s+([A-Za-z0-9._-]{20,})\b/gi },
];

const CONSOLE_CREDENTIAL_PAIR_REGEX =
  /(?:["']?(?:password|passwd|otpCode|otp_code|jwt_secret|api_key|apiKey|private_key|secret_key|smtp_pass)["']?\s*[:=]\s*["']?)([^\s,"'}`]{4,80})/gi;

function isBenignConsoleValue(val = '') {
  return /^(?:null|undefined|true|false|\[object|placeholder|example|dummy|masked|\*+|\.+)$/i.test(
    String(val).trim()
  );
}

/**
 * OWASP A09:2025 — Security Logging and Alerting Failures (DAST Runtime)
 * Memeriksa apakah aplikasi membocorkan token, API Key, JWT, password, atau OTP
 * ke output console browser (console.log / console.error) saat runtime.
 */
export async function runA09LoggingAlertingAudit({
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
  const consoleLogs = sniffer?.getCapturedConsoleLogs ? sniffer.getCapturedConsoleLogs() : [];

  const leaks = [];
  const seenKeys = new Set();

  for (const entry of consoleLogs) {
    const text = String(entry?.text || '');
    if (!text) continue;

    for (const { kind, regex } of CONSOLE_SECRET_PATTERNS) {
      regex.lastIndex = 0;
      let m;
      while ((m = regex.exec(text)) !== null) {
        const raw = m[1] || m[0];
        const masked = maskSecretValue(raw);
        const dedupeKey = `${kind}:${masked}`;
        if (!seenKeys.has(dedupeKey)) {
          seenKeys.add(dedupeKey);
          leaks.push({
            kind,
            masked,
            consoleType: entry.type || 'log',
            url: entry.url || targetUrl,
          });
        }
      }
    }

    CONSOLE_CREDENTIAL_PAIR_REGEX.lastIndex = 0;
    let cm;
    while ((cm = CONSOLE_CREDENTIAL_PAIR_REGEX.exec(text)) !== null) {
      const val = String(cm[1] || '').trim();
      if (!val || isBenignConsoleValue(val) || val.includes('...')) continue;
      const masked = maskSecretValue(val);
      const dedupeKey = `cred:${masked}`;
      if (!seenKeys.has(dedupeKey)) {
        seenKeys.add(dedupeKey);
        leaks.push({
          kind: 'Kredensial / Password di Console',
          masked,
          consoleType: entry.type || 'log',
          url: entry.url || targetUrl,
        });
      }
    }
  }

  if (leaks.length > 0) {
    const first = leaks[0];
    emit(
      createFinding({
        rule_code: 'OWASP_A09_BROWSER_CONSOLE_SECRET_LEAK',
        owasp_category: CATEGORY,
        status_badge: 'PERINGATAN',
        severity: 'MEDIUM',
        check_title: `Kebocoran Data Sensitif di Console Browser (${first.kind})`,
        technical_detail: `Terdeteksi ${leaks.length} pesan console.${first.consoleType} yang mencetak ${first.kind} secara terbuka saat aplikasi berjalan (${first.masked}). Nilai rahasia telah disensor otomatis.`,
        target_origin: primaryOrigin,
        target_url: first.url,
        evidence_payload: leaks
          .slice(0, 3)
          .map((l) => `console.${l.consoleType} -> ${l.kind} (${l.masked})`)
          .join(' | '),
      })
    );
  } else {
    emit(
      createFinding({
        rule_code: 'OWASP_A09_RUNTIME_LOGGING_HYGIENE',
        owasp_category: CATEGORY,
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: 'Output Console Browser Bebas Kebocoran Kredensial (OWASP A09:2025)',
        technical_detail: `Pemeriksaan terhadap ${consoleLogs.length} pesan console browser selama pemindaian runtime tidak menemukan pencetakan password, OTP, JWT, maupun API Key secara terbuka.`,
        target_origin: primaryOrigin,
        target_url: targetUrl,
      })
    );
  }

  return findings;
}
