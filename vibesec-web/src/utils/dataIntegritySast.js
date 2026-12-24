/**
 * Browser-Side Zero-Upload Local SAST — Modul OWASP A08:2025 (Software or Data Integrity Failures).
 * Memindai tag CDN <script>/<link> tanpa SRI integrity=, unsafe deserialization (PHP/Python/Node),
 * dan konfigurasi JWT algorithm "none" 100% di RAM browser.
 */

const CATEGORY = 'A08_DATA_INTEGRITY_FAILURES';

const DYNAMIC_FONT_CSS_HOSTS = new Set([
  'fonts.googleapis.com',
  'fonts.gstatic.com',
  'use.typekit.net',
  'rsms.me',
]);

const VALID_SRI_ATTR_REGEX = /\bintegrity\s*=\s*["']\s*sha(?:256|384|512)-[A-Za-z0-9+/]{16,}/i;
const MARKUP_EXTS = new Set(['.html', '.php', '.jsx', '.tsx', '.vue']);
const JS_EXTS = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx']);

function isExternalCdnUrl(rawUrl = '') {
  const url = String(rawUrl || '').trim();
  if (!/^https?:\/\//i.test(url)) return false;
  try {
    const host = new URL(url).hostname.toLowerCase();
    if (host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]') {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function getHostSafe(rawUrl = '') {
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function getLineFromIndex(content, charIndex) {
  let line = 1;
  for (let i = 0; i < charIndex && i < content.length; i += 1) {
    if (content[i] === '\n') line += 1;
  }
  return line;
}

function dedupeByFile(items, limit = 3) {
  const seen = new Set();
  const out = [];
  for (const item of items) {
    if (seen.has(item.filePath)) continue;
    seen.add(item.filePath);
    out.push(item);
    if (out.length >= limit) break;
  }
  return out;
}

/**
 * Menganalisis integritas aset eksternal (SRI), deserialisasi tidak aman, & JWT alg "none".
 */
export function analyzeDataIntegrityFiles({
  codeFiles = [],
  makeFinding,
  sliceSafeCodeSnippet,
  stripStringsAndRegex,
}) {
  if (!Array.isArray(codeFiles) || codeFiles.length === 0) return [];

  const sriIssues = [];
  const deserIssues = [];
  const jwtNoneIssues = [];
  let scannedCount = 0;

  for (const file of codeFiles) {
    if (!file || file.isEnvFile || !file.content) continue;
    if (/\.(test|spec)\.[jt]sx?$/i.test(file.relPath)) continue;

    const ext = file.ext || '';
    const content = file.content;
    scannedCount += 1;

    // 1. Audit tag eksternal <script> & <link rel="stylesheet"> tanpa SRI
    if (MARKUP_EXTS.has(ext) || /\.blade\.php$/i.test(file.relPath)) {
      const scriptTagRe = /<script\b[^>]*\bsrc\s*=\s*["'](https?:\/\/[^"']+)["'][^>]*>/gi;
      let m;
      while ((m = scriptTagRe.exec(content)) !== null) {
        const fullTag = m[0];
        const assetUrl = m[1];
        if (!isExternalCdnUrl(assetUrl)) continue;
        const isPlainHttp = /^http:\/\//i.test(assetUrl);
        if (isPlainHttp || !VALID_SRI_ATTR_REGEX.test(fullTag)) {
          const lineNumber = getLineFromIndex(content, m.index);
          sriIssues.push({
            filePath: file.relPath,
            lineNumber,
            tag: '<script>',
            url: assetUrl,
            isPlainHttp,
            snippet: sliceSafeCodeSnippet(content, lineNumber),
          });
        }
      }

      const linkTagRe = /<link\b[^>]*>/gi;
      while ((m = linkTagRe.exec(content)) !== null) {
        const fullTag = m[0];
        if (!/\brel\s*=\s*["'][^"']*\bstylesheet\b[^"']*["']/i.test(fullTag)) continue;
        const hrefMatch = /\bhref\s*=\s*["'](https?:\/\/[^"']+)["']/i.exec(fullTag);
        if (!hrefMatch) continue;
        const assetUrl = hrefMatch[1];
        if (!isExternalCdnUrl(assetUrl)) continue;
        if (DYNAMIC_FONT_CSS_HOSTS.has(getHostSafe(assetUrl))) continue;
        if (!VALID_SRI_ATTR_REGEX.test(fullTag)) {
          const lineNumber = getLineFromIndex(content, m.index);
          sriIssues.push({
            filePath: file.relPath,
            lineNumber,
            tag: '<link rel="stylesheet">',
            url: assetUrl,
            isPlainHttp: /^http:\/\//i.test(assetUrl),
            snippet: sliceSafeCodeSnippet(content, lineNumber),
          });
        }
      }
    }

    // 2. Audit Unsafe Deserialization & JWT algorithm 'none'
    const lines = content.split(/\r?\n/);
    const isJs = JS_EXTS.has(ext);
    const isPhp = ext === '.php' || /\.blade\.php$/i.test(file.relPath);
    const isPy = ext === '.py';

    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx];
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('#')) {
        continue;
      }
      const lineNumber = idx + 1;

      if (isJs) {
        const codeOnly = stripStringsAndRegex(line);
        const isRegexLine = /^\s*(?:if|else\s+if)\s*\(\s*\//.test(line) || /\.test\s*\(/.test(line);

        if (
          !isRegexLine &&
          /\b(?:serialize\.unserialize|nodeSerialize\.unserialize|cryo\.parse|vm\.runInNewContext|vm\.runInThisContext)\s*\(/.test(
            codeOnly
          )
        ) {
          const matchSink = codeOnly.match(
            /\b(serialize\.unserialize|nodeSerialize\.unserialize|cryo\.parse|vm\.runInNewContext|vm\.runInThisContext)\b/
          );
          deserIssues.push({
            filePath: file.relPath,
            lineNumber,
            sink: `${matchSink?.[1] || 'unsafe deserialize'}()`,
            snippet: sliceSafeCodeSnippet(content, lineNumber),
          });
        }

        if (
          !isRegexLine &&
          /\balgorithms?\s*:\s*(?:\[\s*['"`]none['"`]\s*\]|['"`]none['"`])/i.test(line) &&
          /\balgorithms?\s*:/.test(codeOnly)
        ) {
          jwtNoneIssues.push({
            filePath: file.relPath,
            lineNumber,
            snippet: sliceSafeCodeSnippet(content, lineNumber),
          });
        }
      } else if (isPhp) {
        if (/\bunserialize\s*\(/.test(line) && !/allowed_classes\s*['"]?\s*=>\s*false/i.test(line)) {
          deserIssues.push({
            filePath: file.relPath,
            lineNumber,
            sink: 'PHP unserialize()',
            snippet: sliceSafeCodeSnippet(content, lineNumber),
          });
        }
      } else if (isPy) {
        if (/\b(?:pickle\.loads?|cPickle\.loads?|marshal\.loads?)\s*\(/.test(line)) {
          const sink = line.match(/\b(pickle\.loads?|cPickle\.loads?|marshal\.loads?)/)?.[1] || 'pickle.loads';
          deserIssues.push({
            filePath: file.relPath,
            lineNumber,
            sink: `Python ${sink}()`,
            snippet: sliceSafeCodeSnippet(content, lineNumber),
          });
        } else if (
          /\byaml\.load\s*\(/.test(line) &&
          !/Loader\s*=\s*(?:yaml\.)?SafeLoader\b/i.test(line)
        ) {
          deserIssues.push({
            filePath: file.relPath,
            lineNumber,
            sink: 'Python yaml.load() tanpa SafeLoader',
            snippet: sliceSafeCodeSnippet(content, lineNumber),
          });
        }
      }
    }
  }

  const findings = [];

  for (const item of dedupeByFile(jwtNoneIssues, 2)) {
    findings.push(
      makeFinding({
        rule_code: 'SAST_A08_JWT_NONE_ALG',
        owasp_category: CATEGORY,
        status_badge: 'PERINGATAN',
        severity: 'CRITICAL',
        check_title: `[SAST] JWT Mengizinkan Algoritma "none" di ${item.filePath}:${item.lineNumber}`,
        technical_detail: `Kode pada "${item.filePath}" baris ${item.lineNumber} mengonfigurasi JWT dengan algoritma "none" tanpa tanda tangan kriptografi, sehingga token dapat dipalsukan dengan mudah.`,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.filePath}:${item.lineNumber} -> algorithm: none`,
      })
    );
  }

  for (const item of dedupeByFile(deserIssues, 3)) {
    findings.push(
      makeFinding({
        rule_code: 'SAST_A08_UNSAFE_DESERIALIZATION',
        owasp_category: CATEGORY,
        status_badge: 'PERINGATAN',
        severity: 'HIGH',
        check_title: `[SAST] Deserialisasi Tidak Aman (${item.sink}) di ${item.filePath}:${item.lineNumber}`,
        technical_detail: `Analisis kode lokal mendeteksi pemanggilan ${item.sink} pada "${item.filePath}" baris ${item.lineNumber}. Memproses objek serialisasi dari input luar berisiko memicu Remote Code Execution (RCE) atau Object Injection.`,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.filePath}:${item.lineNumber} -> ${item.sink}`,
      })
    );
  }

  for (const item of dedupeByFile(sriIssues, 3)) {
    findings.push(
      makeFinding({
        rule_code: 'SAST_A08_MISSING_SRI',
        owasp_category: CATEGORY,
        status_badge: 'PERINGATAN',
        severity: item.isPlainHttp ? 'HIGH' : 'MEDIUM',
        check_title: item.isPlainHttp
          ? `[SAST] Skrip Eksternal HTTP Tanpa Enkripsi di ${item.filePath}:${item.lineNumber}`
          : `[SAST] Aset CDN ${item.tag} Tanpa SRI integrity= di ${item.filePath}:${item.lineNumber}`,
        technical_detail: item.isPlainHttp
          ? `Tag ${item.tag} pada "${item.filePath}" baris ${item.lineNumber} memuat aset eksternal melalui HTTP tanpa enkripsi (${item.url}).`
          : `Tag ${item.tag} pada "${item.filePath}" baris ${item.lineNumber} memuat aset CDN (${item.url}) tanpa atribut integrity="sha384-..." (Subresource Integrity).`,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.filePath}:${item.lineNumber} -> ${item.url}`,
      })
    );
  }

  if (
    scannedCount > 0 &&
    jwtNoneIssues.length === 0 &&
    deserIssues.length === 0 &&
    sriIssues.length === 0
  ) {
    findings.push(
      makeFinding({
        rule_code: 'SAST_A08_INTEGRITY_CHECK',
        owasp_category: CATEGORY,
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: '[SAST] Integritas Aset CDN (SRI) & Serialisasi Aman (OWASP A08:2025)',
        technical_detail: `Pemindaian ${scannedCount} file kode lokal tidak menemukan aset CDN eksternal tanpa SRI, deserialisasi tidak aman, maupun konfigurasi JWT algorithm "none".`,
        target_origin: 'sast://data-integrity',
      })
    );
  }

  return findings;
}
