import { calculateShannonEntropy } from '../owaspRules/a02CryptoAndClientSecret.js';
import { createFinding } from '../owaspRules/findingFactory.js';
import { maskSecretValue } from '../utils/secretMasker.js';
import { sliceSafeCodeSnippet } from './codeSlicer.js';

const CATEGORY = 'A02_CRYPTOGRAPHIC_FAILURES';
const ENTROPY_THRESHOLD = 4.5;

const KNOWN_SECRET_REGEXES = [
  { kind: 'Google / Firebase API Key', regex: /\bAIza[0-9A-Za-z_-]{25,}\b/g },
  { kind: 'OpenAI / Stripe Secret Key', regex: /\b(?:sk_live_|sk_test_|sk-proj-|sk-)[0-9A-Za-z_-]{20,}\b/g },
  { kind: 'GitHub Token', regex: /\b(?:ghp_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,})\b/g },
  { kind: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { kind: 'Slack Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{15,}\b/g },
  { kind: 'Hardcoded JWT', regex: /\beyJ[0-9A-Za-z_-]{15,}\.eyJ[0-9A-Za-z_-]{15,}\.[0-9A-Za-z_-]{15,}\b/g },
];

const CONTEXTUAL_ASSIGN_REGEX =
  /(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key|jwt[_-]?secret|db[_-]?password|password)\s*[:=]\s*['"`]([A-Za-z0-9+/=_-]{20,160})['"`]/gi;

function isBenignExampleValue(val) {
  if (!val) return true;
  if (/^(https?:\/\/|localhost|127\.0\.0\.1|process\.env|import\.meta\.env|your[_-]|example|changeme|placeholder)/i.test(val)) {
    return true;
  }
  return false;
}

/**
 * Local SAST Secret Scanner (FR-SAST-03 #1 & FR-SAST-04):
 * Memindai file kode sumber lokal (bukan .env) untuk hardcoded API Key / token rahasia
 * dengan Prefix Regex + Contextual Shannon Entropy H(X) > 4.5, lalu menyensor nilai & memotong +-4 baris.
 */
export function runSastSecretScanner(files = [], { onFinding } = {}) {
  const findings = [];
  const hits = [];
  const seenKeys = new Set();

  for (const file of files) {
    // .env memang tempat menyimpan konfigurasi lokal; jangan laporkan .env sebagai "hardcoded di kode"
    if (file.isEnvFile || /\.example$/i.test(file.relPath)) continue;

    const lines = file.content.split(/\r?\n/);

    for (let idx = 0; idx < lines.length; idx += 1) {
      const lineNum = idx + 1;
      const lineText = lines[idx];
      if (!lineText || lineText.trim().startsWith('//') || lineText.trim().startsWith('*')) continue;

      // 1. Known Prefix Regex
      for (const { kind, regex } of KNOWN_SECRET_REGEXES) {
        regex.lastIndex = 0;
        let m;
        while ((m = regex.exec(lineText)) !== null) {
          const raw = m[0];
          const masked = maskSecretValue(raw);
          const key = `${file.relPath}:${lineNum}:${masked}`;
          if (!seenKeys.has(key)) {
            seenKeys.add(key);
            hits.push({
              kind,
              filePath: file.relPath,
              lineNumber: lineNum,
              masked,
              entropy: calculateShannonEntropy(raw),
              snippet: sliceSafeCodeSnippet(file.content, lineNum),
            });
          }
        }
      }

      // 2. Contextual Shannon Entropy H(X) > 4.5
      CONTEXTUAL_ASSIGN_REGEX.lastIndex = 0;
      let ctx;
      while ((ctx = CONTEXTUAL_ASSIGN_REGEX.exec(lineText)) !== null) {
        const raw = ctx[1];
        if (isBenignExampleValue(raw)) continue;
        const entropy = calculateShannonEntropy(raw);
        if (entropy > ENTROPY_THRESHOLD) {
          const masked = maskSecretValue(raw);
          const key = `${file.relPath}:${lineNum}:${masked}`;
          if (!seenKeys.has(key)) {
            seenKeys.add(key);
            hits.push({
              kind: 'High-Entropy Hardcoded Secret',
              filePath: file.relPath,
              lineNumber: lineNum,
              masked,
              entropy,
              snippet: sliceSafeCodeSnippet(file.content, lineNum),
            });
          }
        }
      }
    }
  }

  if (hits.length > 0) {
    // Maksimal 3 temuan secret teratas agar laporan tetap ringkas dan jelas
    for (const hit of hits.slice(0, 3)) {
      const finding = createFinding({
        rule_code: 'SAST_A02_HARDCODED_SECRET',
        owasp_category: CATEGORY,
        detection_source: 'SAST',
        status_badge: 'PERINGATAN',
        severity: 'CRITICAL',
        check_title: `[SAST] Hardcoded ${hit.kind} (${hit.masked}) di ${hit.filePath}:${hit.lineNumber}`,
        technical_detail: `Pemindaian kode lokal mendeteksi ${hit.kind} tersimpan langsung di file "${hit.filePath}" baris ${hit.lineNumber} (Shannon Entropy H=${hit.entropy}). Nilai rahasia telah disensor otomatis sebelum dikirim.`,
        target_origin: `sast://${hit.filePath}`,
        file_path: hit.filePath,
        line_number: hit.lineNumber,
        code_snippet: hit.snippet,
        evidence_payload: `${hit.filePath}:${hit.lineNumber} -> ${hit.masked} (H=${hit.entropy})`,
      });
      findings.push(finding);
      onFinding?.(finding);
    }
  } else {
    const passFinding = createFinding({
      rule_code: 'SAST_A02_HARDCODED_SECRET',
      owasp_category: CATEGORY,
      detection_source: 'SAST',
      status_badge: 'LULUS',
      severity: 'NONE',
      check_title: '[SAST] Tidak Ada Hardcoded API Key di Kode Sumber Lokal',
      technical_detail: `Pemindaian Regex & Shannon Entropy (H > ${ENTROPY_THRESHOLD}) pada ${files.length} file kode sumber tidak menemukan API Key atau secret hardcoded.`,
      target_origin: 'sast://project',
    });
    findings.push(passFinding);
    onFinding?.(passFinding);
  }

  return findings;
}
