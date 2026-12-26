import { extractOwaspShortCode } from './findingFactory.js';
import { runA01BrokenAccessControl } from './a01BrokenAccessControl.js';
import { runA02CryptoAndClientSecret } from './a02CryptoAndClientSecret.js';
import { runA03InjectionScanner } from './a03InjectionScanner.js';
import { runA05SecurityMisconfig } from './a05SecurityMisconfig.js';
import { runA07AuthAndCookieAudit } from './a07AuthAndCookieAudit.js';
import { runA08DataIntegrityAudit } from './a08DataIntegrityAudit.js';
import { runA09LoggingAlertingAudit } from './a09LoggingAlertingAudit.js';

/**
 * Orkestrator 5 Modul Aturan OWASP Top 10 (A01, A02, A03, A05, A07) di vibesec-agent.
 * Mengembalikan seluruh temuan terstruktur (PERINGATAN, INFO, LULUS) sambil mengalirkan
 * log & progres secara real-time ke CLI dan WebSocket room.
 */
export async function runAllOwaspRules({
  pwSession,
  page,
  targetUrl,
  preAuthResult,
  postAuthResult,
  sniffer,
  shouldStop = () => false,
  onFinding,
  onProgress,
  onLog,
}) {
  const allFindings = [];

  const handleFinding = (finding) => {
    allFindings.push(finding);
    const shortCode = extractOwaspShortCode(finding.owasp_category);
    onFinding?.(finding, shortCode);
  };

  const modules = [
    {
      code: 'A01',
      label: 'OWASP A01 — Broken Access Control & CORS',
      percent: 50,
      run: () =>
        runA01BrokenAccessControl({
          pwSession,
          targetUrl,
          preAuthResult,
          postAuthResult,
          sniffer,
          onFinding: handleFinding,
        }),
    },
    {
      code: 'A02',
      label: 'OWASP A02 — Crypto Failures & Client Secret Exposure',
      percent: 62,
      run: () =>
        runA02CryptoAndClientSecret({
          page,
          targetUrl,
          preAuthResult,
          postAuthResult,
          sniffer,
          onFinding: handleFinding,
        }),
    },
    {
      code: 'A03',
      label: 'OWASP A03 — Safe XSS & Error-Based SQL/NoSQL Check',
      percent: 76,
      run: () =>
        runA03InjectionScanner({
          pwSession,
          page,
          targetUrl,
          preAuthResult,
          postAuthResult,
          sniffer,
          shouldStop,
          onFinding: handleFinding,
          onProgress,
        }),
    },
    {
      code: 'A05',
      label: 'OWASP A05 — Security Misconfiguration & Active File Probing',
      percent: 88,
      run: () =>
        runA05SecurityMisconfig({
          targetUrl,
          sniffer,
          onFinding: handleFinding,
        }),
    },
    {
      code: 'A07',
      label: 'OWASP A07 — Auth Cookie Flags, Form Hygiene & Rate Limit',
      percent: 86,
      run: () =>
        runA07AuthAndCookieAudit({
          pwSession,
          targetUrl,
          preAuthResult,
          sniffer,
          shouldStop,
          onFinding: handleFinding,
        }),
    },
    {
      code: 'A08',
      label: 'OWASP A08:2025 — Software & Data Integrity (SRI & Serialized Data)',
      percent: 93,
      run: () =>
        runA08DataIntegrityAudit({
          pwSession,
          page,
          targetUrl,
          sniffer,
          onFinding: handleFinding,
        }),
    },
    {
      code: 'A09',
      label: 'OWASP A09:2025 — Security Logging & Console Hygiene Audit',
      percent: 100,
      run: () =>
        runA09LoggingAlertingAudit({
          targetUrl,
          sniffer,
          onFinding: handleFinding,
        }),
    },
  ];

  for (const mod of modules) {
    if (shouldStop() || pwSession?.crashState?.crashed) break;

    onLog?.({
      level: 'info',
      owasp: mod.code,
      message: `Menjalankan ${mod.label}...`,
    });
    onProgress?.({
      percent: mod.percent,
      moduleCode: mod.code,
      detail: mod.label,
    });

    try {
      await mod.run();
    } catch (err) {
      onLog?.({
        level: 'warn',
        owasp: mod.code,
        message: `Modul ${mod.code} selesai dengan catatan: ${err.message}`,
      });
    }
  }

  return allFindings;
}
