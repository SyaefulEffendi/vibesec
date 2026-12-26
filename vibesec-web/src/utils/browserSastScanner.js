/**
 * Browser-Side Zero-Upload Local SAST Scanner (v3.0.0)
 *
 * Membaca folder proyek langsung dari File Manager browser (window.showDirectoryPicker / webkitdirectory)
 * 100% di RAM lokal browser — TIDAK PERNAH meng-upload file kode sumber ke server.
 * Hanya menghasilkan temuan terstruktur (potongan +-4 baris yang sudah disensor) dan
 * fingerprint non-rahasia untuk verifikasi kecocokan proyek di vibesec-agent.
 */

import { analyzeDataIntegrityFiles } from './dataIntegritySast.js';
import { analyzeLoggingAuditFiles } from './loggingAuditSast.js';
import { analyzeSupplyChainManifests, LOCKFILE_NAMES } from './supplyChainSast.js';

const IGNORED_DIRS = new Set([
  'node_modules',
  'vendor',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.vite',
  'storage',
  'coverage',
  '.cache',
  '.turbo',
  '__pycache__',
  '.venv',
  'venv',
]);

const ALLOWED_EXTS = new Set([
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.vue',
  '.php',
  '.py',
  '.html',
  '.json',
]);

const PROJECT_MARKERS = new Set([
  'package.json',
  'composer.json',
  'index.html',
  'index.php',
  'requirements.txt',
  'artisan',
  'vite.config.js',
  'vite.config.ts',
]);

const MAX_FILES = 500;
const MAX_FILE_BYTES = 250 * 1024;
const ENTROPY_THRESHOLD = 4.5;

const INLINE_SECRET_PATTERNS = [
  { kind: 'Google / Firebase API Key', regex: /\bAIza[0-9A-Za-z_-]{20,}\b/g },
  { kind: 'Stripe / OpenAI Secret Key', regex: /\b(?:sk_live_|sk_test_|sk-proj-|sk-)[0-9A-Za-z_-]{18,}\b/g },
  { kind: 'GitHub Personal Access Token', regex: /\b(?:ghp_[0-9A-Za-z]{25,}|github_pat_[0-9A-Za-z_]{25,})\b/g },
  { kind: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { kind: 'Slack Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{15,}\b/g },
  { kind: 'JWT Hardcoded Token', regex: /\beyJ[0-9A-Za-z_-]{15,}\.eyJ[0-9A-Za-z_-]{15,}\.[0-9A-Za-z_-]{15,}\b/g },
];

const CONTEXTUAL_ASSIGN_REGEX =
  /(?:api[_-]?key|secret[_-]?key|client[_-]?secret|auth[_-]?token|private[_-]?key|access[_-]?token|jwt[_-]?secret)\s*[:=]\s*['"`]([A-Za-z0-9_/+=-]{20,120})['"`]/gi;

const ENV_SENSITIVE_ASSIGN =
  /^(\s*(?:export\s+)?[A-Z0-9_]*(?:PASS|PASSWORD|SECRET|KEY|TOKEN|AUTH|SMTP_PASS)[A-Z0-9_]*\s*=\s*['"]?)([^'"\r\n#]{4,})(['"]?.*)$/i;

function getExt(relPath) {
  const idx = relPath.lastIndexOf('.');
  return idx >= 0 ? relPath.slice(idx).toLowerCase() : '';
}

function getBasename(relPath) {
  const parts = relPath.split('/');
  return parts[parts.length - 1] || relPath;
}

export function maskSecretValue(raw = '') {
  const s = String(raw || '').trim();
  if (s.length <= 8) return `${s.slice(0, 2)}...${s.slice(-2)}`;
  if (s.length <= 16) return `${s.slice(0, 4)}...${s.slice(-4)}`;
  return `${s.slice(0, 7)}...${s.slice(-4)}`;
}

function calculateShannonEntropy(str = '') {
  if (!str) return 0;
  const freq = new Map();
  for (const ch of str) freq.set(ch, (freq.get(ch) || 0) + 1);
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

function isBenignExampleValue(val = '') {
  return /^(your[_-]|example|changeme|placeholder|dummy|replace[_-]|xxx+|123456|abcdef|http:\/\/|https:\/\/)/i.test(
    String(val).trim()
  );
}

function sanitizeCodeLine(line = '') {
  let safe = String(line);
  for (const { regex } of INLINE_SECRET_PATTERNS) {
    regex.lastIndex = 0;
    safe = safe.replace(regex, (m) => maskSecretValue(m));
  }
  const envMatch = safe.match(ENV_SENSITIVE_ASSIGN);
  if (envMatch) {
    safe = `${envMatch[1]}${maskSecretValue(envMatch[2].trim())}${envMatch[3]}`;
  }
  return safe;
}

function sliceSafeCodeSnippet(fileContent, targetLine, radius = 4) {
  if (!fileContent || !targetLine || targetLine < 1) return null;
  const lines = String(fileContent).split(/\r?\n/);
  const startLine = Math.max(1, targetLine - radius);
  const endLine = Math.min(lines.length, targetLine + radius);
  const padWidth = String(endLine).length;
  const out = [];
  for (let ln = startLine; ln <= endLine; ln += 1) {
    const marker = ln === targetLine ? '>' : ' ';
    const numStr = String(ln).padStart(padWidth, ' ');
    const safeText = sanitizeCodeLine(lines[ln - 1] ?? '').slice(0, 180);
    out.push(`${marker} ${numStr} | ${safeText}`);
  }
  return out.join('\n');
}

function extractTitleFromHtml(html) {
  const match = String(html || '').match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (!match) return '';
  return match[1]
    .replace(/\{\{[\s\S]*?\}\}/g, ' ')
    .replace(/<\?php[\s\S]*?\?>/gi, ' ')
    .replace(/<%[\s\S]*?%>/g, ' ')
    .replace(/\{[^}]*\}/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function shouldSkipRelPath(relPath) {
  const parts = relPath.split('/');
  for (let i = 0; i < parts.length - 1; i += 1) {
    if (IGNORED_DIRS.has(parts[i])) return true;
    if (parts[i] === 'public' && parts[i + 1] === 'build') return true;
  }
  const base = parts[parts.length - 1];
  if (
    base.endsWith('.min.js') ||
    base.endsWith('.min.css') ||
    base.endsWith('.map') ||
    base === 'package-lock.json' ||
    base === 'yarn.lock' ||
    base === 'pnpm-lock.yaml' ||
    base === 'composer.lock'
  ) {
    return true;
  }
  return false;
}

function isScannableFile(relPath) {
  const base = getBasename(relPath);
  if (base === '.env' || base === 'artisan' || base === 'requirements.txt') return true;
  const ext = getExt(relPath);
  return ALLOWED_EXTS.has(ext);
}

/**
 * Mengumpulkan file kode sumber dari FileSystemDirectoryHandle (window.showDirectoryPicker).
 */
export async function collectFilesFromDirectoryHandle(dirHandle) {
  const files = [];
  const lockfiles = [];
  const rootEntries = new Set();
  const subEntries = new Set();

  async function walk(handle, prefix = '', depth = 0) {
    if (files.length >= MAX_FILES) return;

    for await (const [name, entry] of handle.entries()) {
      if (files.length >= MAX_FILES) break;
      const relPath = prefix ? `${prefix}/${name}` : name;

      if (depth === 0) rootEntries.add(name);
      if (depth === 1) subEntries.add(name);

      if (entry.kind === 'directory') {
        if (IGNORED_DIRS.has(name)) continue;
        if (prefix === 'public' && name === 'build') continue;
        await walk(entry, relPath, depth + 1);
      } else if (entry.kind === 'file') {
        if (LOCKFILE_NAMES.has(name.toLowerCase())) {
          lockfiles.push(relPath);
          continue;
        }
        if (shouldSkipRelPath(relPath) || !isScannableFile(relPath)) continue;
        try {
          const fileObj = await entry.getFile();
          if (fileObj.size === 0 || fileObj.size > MAX_FILE_BYTES) continue;
          const content = await fileObj.text();
          if (content.includes('\u0000')) continue;
          files.push({
            relPath,
            ext: getExt(relPath),
            isEnvFile: /(^|\/)\.env$/i.test(relPath),
            content,
          });
        } catch {
          // Lewati file yang tidak bisa dibaca
        }
      }
    }
  }

  await walk(dirHandle, '', 0);
  return {
    folderName: dirHandle.name || 'project',
    files,
    lockfiles,
    markerFound:
      Array.from(rootEntries).some((n) => PROJECT_MARKERS.has(n)) ||
      Array.from(subEntries).some((n) => PROJECT_MARKERS.has(n)),
  };
}

/**
 * Fallback untuk browser tanpa window.showDirectoryPicker: membaca FileList dari <input webkitdirectory>.
 */
export async function collectFilesFromFileList(fileList) {
  const arr = Array.from(fileList || []);
  if (arr.length === 0) {
    return { folderName: '', files: [], lockfiles: [], markerFound: false };
  }

  const firstParts = String(arr[0].webkitRelativePath || arr[0].name).split('/');
  const folderName = firstParts.length > 1 ? firstParts[0] : 'project';

  const files = [];
  const lockfiles = [];
  let markerFound = false;

  for (const fileObj of arr) {
    const rawRel = String(fileObj.webkitRelativePath || fileObj.name).replace(/\\/g, '/');
    const relPath = rawRel.startsWith(`${folderName}/`) ? rawRel.slice(folderName.length + 1) : rawRel;
    if (!relPath) continue;

    const parts = relPath.split('/');
    const base = parts[parts.length - 1];
    const inIgnoredDir = parts.slice(0, -1).some((seg) => IGNORED_DIRS.has(seg));
    if (!inIgnoredDir && LOCKFILE_NAMES.has(base.toLowerCase())) {
      lockfiles.push(relPath);
      continue;
    }

    if (shouldSkipRelPath(relPath)) continue;

    if (parts.length <= 2 && PROJECT_MARKERS.has(base)) {
      markerFound = true;
    }

    if (!isScannableFile(relPath)) continue;
    if (files.length >= MAX_FILES) continue;
    if (fileObj.size === 0 || fileObj.size > MAX_FILE_BYTES) continue;

    try {
      const content = await fileObj.text();
      if (content.includes('\u0000')) continue;
      files.push({
        relPath,
        ext: getExt(relPath),
        isEnvFile: /(^|\/)\.env$/i.test(relPath),
        content,
      });
    } catch {
      // ignore
    }
  }

  return { folderName, files, lockfiles, markerFound };
}

function detectStackAndFingerprint(folderName, files) {
  const tags = new Set();
  const appNames = new Set([folderName]);
  let hasPackageJson = false;
  let hasComposer = false;
  let hasArtisan = false;

  for (const f of files) {
    const base = getBasename(f.relPath);
    if (base === 'artisan') {
      hasArtisan = true;
      tags.add('Laravel');
    }
    if (base === 'requirements.txt') tags.add('Python');
    if (base === 'package.json' && f.relPath.split('/').length <= 2) {
      hasPackageJson = true;
      try {
        const pkg = JSON.parse(f.content);
        if (pkg?.name) appNames.add(String(pkg.name));
        const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        if (deps.next) tags.add('Next.js');
        else if (deps.react) tags.add('React');
        if (deps.vue) tags.add('Vue');
        if (deps.vite) tags.add('Vite');
        if (deps.express) tags.add('Express.js');
        if (deps.fastify) tags.add('Fastify');
        if (deps['@prisma/client'] || deps.prisma) tags.add('Prisma');
      } catch {
        // ignore
      }
    }
    if (base === 'composer.json' && f.relPath.split('/').length <= 2) {
      hasComposer = true;
      if (!tags.has('Laravel')) tags.add('PHP');
      try {
        const comp = JSON.parse(f.content);
        if (comp?.name) appNames.add(String(comp.name));
        if (comp?.require?.['laravel/framework']) tags.add('Laravel');
      } catch {
        // ignore
      }
    }
    if (f.isEnvFile) {
      const appNameMatch = f.content.match(/^\s*(?:APP_NAME|VITE_APP_NAME)\s*=\s*["']?([^"'\r\n#]+)["']?/m);
      if (appNameMatch?.[1]) appNames.add(appNameMatch[1].trim());
    }
  }

  const staticTitles = [];
  const indexHtmlTitles = [];
  let hasDynamicTitle = false;

  for (const f of files) {
    if (!/\.(html|php|jsx|tsx|vue)$/i.test(f.relPath)) continue;
    const isIndexHtml = /(^|\/)index\.html$/i.test(f.relPath);
    const rawMatches = f.content.match(/<title[^>]*>[\s\S]*?<\/title>/gi) || [];
    for (const rawTag of rawMatches) {
      const isDynamic = /\{\{|<\?php|<%|\{[^}]*\}|%[A-Z0-9_]+%/i.test(rawTag);
      if (isDynamic) hasDynamicTitle = true;
      const cleaned = extractTitleFromHtml(rawTag);
      if (cleaned) {
        staticTitles.push(cleaned);
        if (isIndexHtml && !isDynamic) indexHtmlTitles.push(cleaned);
      }
    }
    const nextMeta = f.content.match(/\bmetadata\s*=\s*\{[\s\S]{0,250}?title\s*:\s*['"`]([^'"`]{2,120})['"`]/);
    if (nextMeta?.[1]) staticTitles.push(nextMeta[1].trim());
  }

  const detectedStack = tags.size > 0 ? Array.from(tags).join(' + ') : 'Web Project';
  const stackLower = detectedStack.toLowerCase();

  return {
    detectedStack,
    fingerprint: {
      folderName,
      detectedStack,
      hasPhp: hasArtisan || hasComposer || files.some((f) => f.ext === '.php'),
      hasLaravel: hasArtisan || stackLower.includes('laravel'),
      hasPackageJson,
      hasVite:
        stackLower.includes('vite') ||
        files.some((f) => /(^|\/)vite\.config\.(js|ts|mjs|cjs)$/i.test(f.relPath)),
      hasNext:
        stackLower.includes('next') ||
        files.some((f) => /(^|\/)next\.config\.(js|ts|mjs|cjs)$/i.test(f.relPath)),
      hasVue: stackLower.includes('vue') || files.some((f) => f.ext === '.vue'),
      staticTitles: Array.from(new Set(staticTitles)).slice(0, 12),
      indexHtmlTitles: Array.from(new Set(indexHtmlTitles)).slice(0, 6),
      hasDynamicTitle,
      appNames: Array.from(appNames).slice(0, 12),
      relPathsLower: files
        .map((f) => f.relPath.toLowerCase())
        .filter((p) => p.includes('main.') || p.includes('index.') || p.includes('app.') || p.endsWith('.config.js') || p.endsWith('.config.ts'))
        .slice(0, 60),
    },
  };
}

function makeFinding(fields) {
  return {
    rule_code: String(fields.rule_code).slice(0, 50),
    owasp_category: fields.owasp_category,
    detection_source: 'SAST',
    status_badge: fields.status_badge,
    severity: fields.severity,
    check_title: String(fields.check_title || '').slice(0, 200),
    technical_detail: String(fields.technical_detail || '').slice(0, 2000),
    target_origin: fields.target_origin ? String(fields.target_origin).slice(0, 120) : 'sast://project',
    target_url: null,
    element_selector: null,
    evidence_payload: fields.evidence_payload ? String(fields.evidence_payload).slice(0, 2000) : null,
    file_path: fields.file_path ? String(fields.file_path).slice(0, 500) : null,
    line_number: Number.isInteger(fields.line_number) && fields.line_number > 0 ? fields.line_number : null,
    code_snippet: fields.code_snippet ? String(fields.code_snippet).slice(0, 3000) : null,
  };
}

function dedupeByFile(arr, max = 3) {
  const seen = new Set();
  const out = [];
  for (const item of arr) {
    if (seen.has(item.filePath)) continue;
    seen.add(item.filePath);
    out.push(item);
    if (out.length >= max) break;
  }
  return out;
}

function stripStringsAndRegex(line = '') {
  let out = '';
  let i = 0;
  const n = line.length;
  let prevNonSpace = '';

  while (i < n) {
    const ch = line[i];

    // Komentar satu baris // ...
    if (ch === '/' && line[i + 1] === '/') break;

    // String literal ('...', "...", `...`)
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      out += ' ';
      i += 1;
      while (i < n) {
        if (line[i] === '\\') {
          i += 2;
          continue;
        }
        if (line[i] === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      prevNonSpace = quote;
      continue;
    }

    // Regex literal (/pattern/flags) — hanya setelah token ekspresi yang valid
    if (
      ch === '/' &&
      line[i + 1] !== '*' &&
      (prevNonSpace === '' || '(=,:[!&|?{};\n'.includes(prevNonSpace))
    ) {
      let j = i + 1;
      let inClass = false;
      let closed = false;
      while (j < n) {
        if (line[j] === '\\') {
          j += 2;
          continue;
        }
        if (line[j] === '[') inClass = true;
        else if (line[j] === ']') inClass = false;
        else if (line[j] === '/' && !inClass) {
          closed = true;
          j += 1;
          while (j < n && /[a-z]/i.test(line[j])) j += 1;
          break;
        }
        j += 1;
      }
      if (closed) {
        out += ' ';
        i = j;
        prevNonSpace = '/';
        continue;
      }
    }

    out += ch;
    if (!/\s/.test(ch)) prevNonSpace = ch;
    i += 1;
  }

  return out;
}

/**
 * Menjalankan analisis Local SAST 100% di memori browser (Zero-Upload Privacy).
 * Hanya membaca kode di browser, menghasilkan temuan tersensor + fingerprint non-rahasia.
 */
export function analyzeCollectedProjectFiles({ folderName, files, lockfiles = null, markerFound }) {
  const startedAt = performance.now();

  if (!markerFound) {
    return {
      ok: false,
      error: `Folder "${folderName || '(kosong)'}" tidak memiliki file penanda proyek web (package.json, composer.json, index.html, index.php, atau artisan). Pilih folder root proyekmu.`,
    };
  }

  const codeFiles = files.filter((f) => f.ext !== '.json' && getBasename(f.relPath) !== 'artisan' && getBasename(f.relPath) !== 'requirements.txt');
  const { detectedStack, fingerprint } = detectStackAndFingerprint(folderName, files);

  const findings = [];
  const secretHits = [];
  const seenSecrets = new Set();
  const buckets = { xss: [], sqli: [], codeExec: [], cors: [], cookie: [], debug: [] };

  for (const file of codeFiles) {
    const lines = file.content.split(/\r?\n/);
    const fileHasCredsTrue = /Access-Control-Allow-Credentials['"`]\s*,\s*['"`]true['"`]|credentials\s*:\s*true/i.test(
      file.content
    );
    const isJsLike = ['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx'].includes(file.ext);

    for (let idx = 0; idx < lines.length; idx += 1) {
      const lineNum = idx + 1;
      const line = lines[idx];
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) continue;

      if (file.isEnvFile) {
        if (/^\s*APP_DEBUG\s*=\s*true\b/i.test(line)) {
          buckets.debug.push({
            filePath: file.relPath,
            lineNumber: lineNum,
            detail: 'APP_DEBUG=true aktif pada file .env lokal.',
            snippet: sliceSafeCodeSnippet(file.content, lineNum, 2),
          });
        }
        continue;
      }

      // 1. Secret scanning (Prefix Regex + Contextual Shannon Entropy H(X) > 4.5)
      if (!/\.(test|spec)\.[jt]sx?$/i.test(file.relPath)) {
        for (const { kind, regex } of INLINE_SECRET_PATTERNS) {
          regex.lastIndex = 0;
          let m;
          while ((m = regex.exec(line)) !== null) {
            const raw = m[0];
            if (isBenignExampleValue(raw)) continue;
            const masked = maskSecretValue(raw);
            const key = `${file.relPath}:${lineNum}:${masked}`;
            if (!seenSecrets.has(key)) {
              seenSecrets.add(key);
              secretHits.push({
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

        CONTEXTUAL_ASSIGN_REGEX.lastIndex = 0;
        let cm;
        while ((cm = CONTEXTUAL_ASSIGN_REGEX.exec(line)) !== null) {
          const raw = cm[1];
          if (isBenignExampleValue(raw)) continue;
          const entropy = calculateShannonEntropy(raw);
          if (entropy > ENTROPY_THRESHOLD) {
            const masked = maskSecretValue(raw);
            const key = `${file.relPath}:${lineNum}:${masked}`;
            if (!seenSecrets.has(key)) {
              seenSecrets.add(key);
              secretHits.push({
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

      // 2. XSS Sinks
      if (isJsLike) {
        const codeOnly = stripStringsAndRegex(line);
        const isRegexTestLine = /^\s*(?:if|else\s+if)\s*\(\s*\//.test(line) || /\.test\s*\(\s*line\b/.test(line);

        if (/\bdangerouslySetInnerHTML\s*=\s*\{/.test(codeOnly)) {
          buckets.xss.push({
            filePath: file.relPath,
            lineNumber: lineNum,
            sink: 'dangerouslySetInnerHTML',
            snippet: sliceSafeCodeSnippet(file.content, lineNum),
          });
        } else if (
          /\.\s*(?:innerHTML|outerHTML)\s*=/.test(codeOnly) &&
          !/\.\s*(?:innerHTML|outerHTML)\s*=\s*['"`][^'"`]*['"`]\s*;?\s*$/.test(line)
        ) {
          buckets.xss.push({
            filePath: file.relPath,
            lineNumber: lineNum,
            sink: '.innerHTML',
            snippet: sliceSafeCodeSnippet(file.content, lineNum),
          });
        } else if (/\bdocument\.write(?:ln)?\s*\(/.test(codeOnly)) {
          buckets.xss.push({
            filePath: file.relPath,
            lineNumber: lineNum,
            sink: 'document.write',
            snippet: sliceSafeCodeSnippet(file.content, lineNum),
          });
        }

        // 3. Raw SQL Concatenation (JS/TS)
        if (
          !isRegexTestLine &&
          /\.(?:query|execute|\$queryRawUnsafe|\$executeRawUnsafe|raw)\s*\(\s*(?:`[^`]*\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^`]*\$\{|['"][^'"]*\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^'"]*['"]\s*\+)/i.test(
            line
          )
        ) {
          buckets.sqli.push({
            filePath: file.relPath,
            lineNumber: lineNum,
            sink: 'raw SQL query',
            snippet: sliceSafeCodeSnippet(file.content, lineNum),
          });
        }

        // 4. Dangerous eval / exec (abaikan teks string, komentar, & literal regex)
        if (/(?:^|[^\w.$])eval\s*\(\s*[^)\s]/.test(codeOnly)) {
          buckets.codeExec.push({
            filePath: file.relPath,
            lineNumber: lineNum,
            sink: 'eval()',
            snippet: sliceSafeCodeSnippet(file.content, lineNum),
          });
        } else if (
          !isRegexTestLine &&
          /(?:^|[^\w$])exec(?:Sync)?\s*\(/.test(codeOnly) &&
          /\bexec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|[^'"`)]+\+)/.test(line)
        ) {
          buckets.codeExec.push({
            filePath: file.relPath,
            lineNumber: lineNum,
            sink: 'exec()',
            snippet: sliceSafeCodeSnippet(file.content, lineNum),
          });
        }

        // 5. CORS Misconfiguration
        if (
          !isRegexTestLine &&
          /setHeader\s*\(\s*['"`]Access-Control-Allow-Origin['"`]\s*,/i.test(line) &&
          fileHasCredsTrue &&
          /(?:\|\|\s*['"`]\*['"`]|['"`]\*['"`]|,\s*origin\b)/i.test(line)
        ) {
          const ctx = lines.slice(Math.max(0, idx - 4), idx + 1).join('\n');
          if (!/ALLOWED_ORIGINS\.has|whitelist/i.test(ctx)) {
            buckets.cors.push({
              filePath: file.relPath,
              lineNumber: lineNum,
              detail: 'Header Access-Control-Allow-Origin diatur bebas bersama credentials: true.',
              snippet: sliceSafeCodeSnippet(file.content, lineNum),
            });
          }
        } else if (
          !isRegexTestLine &&
          /\bcors\s*\(\s*\{[^}]*origin\s*:\s*(?:['"`]\*['"`]|true)[^}]*credentials\s*:\s*true/i.test(line)
        ) {
          buckets.cors.push({
            filePath: file.relPath,
            lineNumber: lineNum,
            detail: 'Middleware cors() mengaktifkan origin wildcard/true bersama credentials: true.',
            snippet: sliceSafeCodeSnippet(file.content, lineNum),
          });
        }

        // 6. Insecure Cookie Config
        if (!isRegexTestLine && /setHeader\s*\(\s*['"`]Set-Cookie['"`]\s*,/i.test(line)) {
          const isDelete = /max-age\s*=\s*0/i.test(line);
          const hasHttpOnly = /httponly/i.test(line);
          const hasSameSite = /samesite\s*=/i.test(line);
          if (!isDelete && (!hasHttpOnly || !hasSameSite)) {
            buckets.cookie.push({
              filePath: file.relPath,
              lineNumber: lineNum,
              detail: `Header Set-Cookie di ${file.relPath}:${lineNum} tidak menyertakan flag HttpOnly / SameSite.`,
              snippet: sliceSafeCodeSnippet(file.content, lineNum),
            });
          }
        } else if (/\bhttpOnly\s*:\s*false\b/.test(codeOnly)) {
          buckets.cookie.push({
            filePath: file.relPath,
            lineNumber: lineNum,
            detail: 'Konfigurasi cookie secara eksplisit menyetel httpOnly: false.',
            snippet: sliceSafeCodeSnippet(file.content, lineNum),
          });
        }
      } else {
        // Vue / Blade / PHP patterns
        if (/\bv-html\s*=|\{!!\s*[^!]+!!\}/.test(line)) {
          buckets.xss.push({
            filePath: file.relPath,
            lineNumber: lineNum,
            sink: line.includes('v-html') ? 'v-html' : 'Blade {!! !!}',
            snippet: sliceSafeCodeSnippet(file.content, lineNum),
          });
        }
        if (
          file.ext === '.php' &&
          /(?:mysqli_query|mysql_query|DB::raw|DB::select)\s*\([^)]*(?:\.\s*\$|"\s*SELECT[^"]*\$)/i.test(line)
        ) {
          buckets.sqli.push({
            filePath: file.relPath,
            lineNumber: lineNum,
            sink: 'PHP Raw SQL',
            snippet: sliceSafeCodeSnippet(file.content, lineNum),
          });
        }
        if (file.ext === '.php' && /\b(?:eval|shell_exec|system|passthru)\s*\(\s*\$/i.test(line)) {
          buckets.codeExec.push({
            filePath: file.relPath,
            lineNumber: lineNum,
            sink: 'PHP eval/exec',
            snippet: sliceSafeCodeSnippet(file.content, lineNum),
          });
        }
      }
    }
  }

  // Emit Hardcoded Secrets (A04:2025 Cryptographic Failures)
  if (secretHits.length > 0) {
    for (const hit of secretHits.slice(0, 3)) {
      findings.push(
        makeFinding({
          rule_code: 'SAST_A02_HARDCODED_SECRET',
          owasp_category: 'A04_CRYPTOGRAPHIC_FAILURES',
          status_badge: 'PERINGATAN',
          severity: 'CRITICAL',
          check_title: `[SAST] Hardcoded ${hit.kind} (${hit.masked}) di ${hit.filePath}:${hit.lineNumber}`,
          technical_detail: `Pemindaian kode lokal mendeteksi ${hit.kind} tersimpan langsung di file "${hit.filePath}" baris ${hit.lineNumber} (Shannon Entropy H=${hit.entropy}). Nilai rahasia telah disensor otomatis sebelum dikirim.`,
          target_origin: `sast://${hit.filePath}`,
          file_path: hit.filePath,
          line_number: hit.lineNumber,
          code_snippet: hit.snippet,
          evidence_payload: `${hit.filePath}:${hit.lineNumber} -> ${hit.masked} (H=${hit.entropy})`,
        })
      );
    }
  } else {
    findings.push(
      makeFinding({
        rule_code: 'SAST_A02_HARDCODED_SECRET',
        owasp_category: 'A04_CRYPTOGRAPHIC_FAILURES',
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: '[SAST] Tidak Ada Hardcoded API Key / Secret di Kode Sumber',
        technical_detail: `Pemindaian ${codeFiles.length} file kode lokal (Regex + Shannon Entropy H > 4.5) tidak menemukan API Key atau token hardcoded.`,
      })
    );
  }

  // Emit XSS Sinks (A05:2025 Injection)
  const xssItems = dedupeByFile(buckets.xss, 3);
  if (xssItems.length > 0) {
    for (const item of xssItems) {
      findings.push(
        makeFinding({
          rule_code: 'SAST_A03_XSS_DANGEROUS_SINK',
          owasp_category: 'A05_INJECTION',
          status_badge: 'PERINGATAN',
          severity: 'HIGH',
          check_title: `[SAST] Sink HTML Berisiko XSS (${item.sink}) di ${item.filePath}:${item.lineNumber}`,
          technical_detail: `Analisis kode lokal menemukan penggunaan "${item.sink}" tanpa sanitasi di "${item.filePath}" baris ${item.lineNumber}.`,
          target_origin: `sast://${item.filePath}`,
          file_path: item.filePath,
          line_number: item.lineNumber,
          code_snippet: item.snippet,
          evidence_payload: `${item.filePath}:${item.lineNumber} -> ${item.sink}`,
        })
      );
    }
  } else {
    findings.push(
      makeFinding({
        rule_code: 'SAST_A03_XSS_DANGEROUS_SINK',
        owasp_category: 'A05_INJECTION',
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: '[SAST] Tidak Ada Sink XSS Berbahaya di Kode Sumber',
        technical_detail: `Analisis pada ${codeFiles.length} file kode lokal tidak menemukan penggunaan dangerouslySetInnerHTML, innerHTML, v-html, maupun Blade {!! !!}.`,
      })
    );
  }

  // Emit Raw SQL Concat (A05:2025 Injection)
  const sqliItems = dedupeByFile(buckets.sqli, 3);
  if (sqliItems.length > 0) {
    for (const item of sqliItems) {
      findings.push(
        makeFinding({
          rule_code: 'SAST_A03_RAW_SQL_CONCAT',
          owasp_category: 'A05_INJECTION',
          status_badge: 'PERINGATAN',
          severity: 'CRITICAL',
          check_title: `[SAST] Potensi Raw SQL Concatenation (${item.sink}) di ${item.filePath}:${item.lineNumber}`,
          technical_detail: `Analisis kode lokal mendeteksi penggabungan variabel dinamis langsung ke dalam string kueri SQL pada "${item.filePath}" baris ${item.lineNumber}.`,
          target_origin: `sast://${item.filePath}`,
          file_path: item.filePath,
          line_number: item.lineNumber,
          code_snippet: item.snippet,
          evidence_payload: `${item.filePath}:${item.lineNumber} -> ${item.sink}`,
        })
      );
    }
  } else {
    findings.push(
      makeFinding({
        rule_code: 'SAST_A03_RAW_SQL_CONCAT',
        owasp_category: 'A05_INJECTION',
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: '[SAST] Tidak Ada Pola Raw SQL Concatenation di Kode Sumber',
        technical_detail: `Analisis pada ${codeFiles.length} file kode lokal tidak menemukan penggabungan variabel dinamis langsung ke raw query SQL.`,
      })
    );
  }

  for (const item of dedupeByFile(buckets.codeExec, 2)) {
    findings.push(
      makeFinding({
        rule_code: 'SAST_A03_CODE_EXEC_SINK',
        owasp_category: 'A05_INJECTION',
        status_badge: 'PERINGATAN',
        severity: 'CRITICAL',
        check_title: `[SAST] Eksekusi Dinamis Berbahaya (${item.sink}) di ${item.filePath}:${item.lineNumber}`,
        technical_detail: `Analisis kode lokal mendeteksi pemanggilan ${item.sink} dengan argumen dinamis pada "${item.filePath}" baris ${item.lineNumber}.`,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.filePath}:${item.lineNumber} -> ${item.sink}`,
      })
    );
  }

  for (const item of dedupeByFile(buckets.cors, 2)) {
    findings.push(
      makeFinding({
        rule_code: 'SAST_A01_CORS_WILDCARD',
        owasp_category: 'A01_BROKEN_ACCESS_CONTROL',
        status_badge: 'PERINGATAN',
        severity: 'HIGH',
        check_title: `[SAST] Konfigurasi CORS Bebas + Credentials di ${item.filePath}:${item.lineNumber}`,
        technical_detail: item.detail,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.filePath}:${item.lineNumber}`,
      })
    );
  }

  for (const item of dedupeByFile(buckets.cookie, 2)) {
    findings.push(
      makeFinding({
        rule_code: 'SAST_A07_INSECURE_COOKIE_CODE',
        owasp_category: 'A07_AUTH_FAILURES',
        status_badge: 'PERINGATAN',
        severity: 'HIGH',
        check_title: `[SAST] Pengaturan Cookie Tanpa HttpOnly/SameSite di ${item.filePath}:${item.lineNumber}`,
        technical_detail: item.detail,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.filePath}:${item.lineNumber}`,
      })
    );
  }

  for (const item of dedupeByFile(buckets.debug, 1)) {
    findings.push(
      makeFinding({
        rule_code: 'SAST_A05_DEBUG_MISCONFIG',
        owasp_category: 'A02_SECURITY_MISCONFIGURATION',
        status_badge: 'PERINGATAN',
        severity: 'MEDIUM',
        check_title: `[SAST] Mode Debug Aktif (APP_DEBUG=true) di ${item.filePath}:${item.lineNumber}`,
        technical_detail: item.detail,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.filePath}:${item.lineNumber} -> APP_DEBUG=true`,
      })
    );
  }

  // Audit OWASP A03:2025 — Software Supply Chain Failures (package.json / composer.json / requirements.txt / lockfile)
  const supplyChainFindings = analyzeSupplyChainManifests({
    files,
    lockfiles,
    makeFinding,
    sliceSafeCodeSnippet,
  });
  findings.push(...supplyChainFindings);

  // Audit OWASP A08:2025 — Software or Data Integrity Failures (SRI CDN, unsafe deserialization, JWT alg none)
  const integrityFindings = analyzeDataIntegrityFiles({
    codeFiles,
    makeFinding,
    sliceSafeCodeSnippet,
    stripStringsAndRegex,
  });
  findings.push(...integrityFindings);

  // Audit OWASP A09:2025 — Security Logging and Alerting Failures (kebocoran log sensitif & audit gagal login)
  const loggingFindings = analyzeLoggingAuditFiles({
    codeFiles,
    makeFinding,
    sliceSafeCodeSnippet,
  });
  findings.push(...loggingFindings);

  return {
    ok: true,
    folderName,
    detectedStack,
    filesScanned: codeFiles.length,
    durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    findings,
    fingerprint,
  };
}
