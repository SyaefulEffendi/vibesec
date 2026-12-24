import fs from 'node:fs/promises';
import path from 'node:path';
import fg from 'fast-glob';
import { createFinding } from '../owaspRules/findingFactory.js';
import { sliceSafeCodeSnippet } from './codeSlicer.js';
import { DEFAULT_IGNORE_PATTERNS } from './folderValidator.js';

const CATEGORY = 'A03_SOFTWARE_SUPPLY_CHAIN_FAILURES';

const JS_LOCKFILES = [
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lock',
  'bun.lockb',
];

const PHP_LOCKFILES = ['composer.lock'];

const LIFECYCLE_SCRIPT_KEYS = new Set([
  'preinstall',
  'install',
  'postinstall',
  'prepare',
  'pre-install-cmd',
  'post-install-cmd',
  'post-update-cmd',
]);

const SUSPICIOUS_SCRIPT_PATTERNS = [
  { label: 'curl/wget piped to shell', regex: /\b(?:curl|wget)\b[^|;&\n]{3,}\|\s*(?:sh|bash|zsh|node|python|php)\b/i },
  { label: 'PowerShell encoded/remote execution', regex: /\bpowershell(?:\.exe)?\b[^\n]*(?:-enc|-encodedcommand|invoke-expression|\biex\b|downloadstring)/i },
  { label: 'base64 decode piped to shell', regex: /\bbase64\b[^\n]*(?:-d|--decode)[^\n]*\|\s*(?:sh|bash|zsh|eval)\b/i },
  { label: 'eval remote fetch', regex: /\beval\s+["'`]?\$\((?:curl|wget)\b/i },
];

/**
 * Kurasi advisori CVE kritis/tinggi yang sering muncul pada dependensi proyek web lokal
 * hasil AI-assisted coding (100% deterministik & offline tanpa request internet).
 */
export const KNOWN_VULNERABLE_PACKAGES = [
  {
    ecosystem: 'npm',
    name: 'lodash',
    cve: 'CVE-2021-23337 / CVE-2020-8203',
    fixedIn: '4.17.21',
    summary: 'Prototype Pollution & Command Injection pada lodash versi lama',
    isVulnerable: (v) => compareSemver(v, [4, 17, 21]) < 0,
  },
  {
    ecosystem: 'npm',
    name: 'axios',
    cve: 'CVE-2023-45857',
    fixedIn: '1.6.0',
    summary: 'Kebocoran header sensitif / XSRF-TOKEN lintas host pada axios versi lama',
    isVulnerable: (v) => compareSemver(v, [1, 6, 0]) < 0,
  },
  {
    ecosystem: 'npm',
    name: 'jsonwebtoken',
    cve: 'CVE-2022-23529',
    fixedIn: '9.0.0',
    summary: 'Kerentanan validasi kunci / arbitrary file write pada jsonwebtoken < 9.0.0',
    isVulnerable: (v) => compareSemver(v, [9, 0, 0]) < 0,
  },
  {
    ecosystem: 'npm',
    name: 'express',
    cve: 'CVE-2024-29041',
    fixedIn: '4.19.2',
    summary: 'Open Redirect & XSS pada res.redirect() di express < 4.19.2',
    isVulnerable: (v) => compareSemver(v, [4, 19, 2]) < 0,
  },
  {
    ecosystem: 'npm',
    name: 'next',
    cve: 'CVE-2025-29927',
    fixedIn: '14.2.25 / 15.2.3',
    summary: 'Bypass Middleware Authorization melalui header x-middleware-subrequest',
    isVulnerable: (v) =>
      compareSemver(v, [12, 3, 5]) < 0 ||
      (v[0] === 13 && compareSemver(v, [13, 5, 9]) < 0) ||
      (v[0] === 14 && compareSemver(v, [14, 2, 25]) < 0) ||
      (v[0] === 15 && compareSemver(v, [15, 2, 3]) < 0),
  },
  {
    ecosystem: 'npm',
    name: 'minimist',
    cve: 'CVE-2021-44906',
    fixedIn: '1.2.6',
    summary: 'Prototype Pollution pada parser argumen minimist < 1.2.6',
    isVulnerable: (v) => compareSemver(v, [1, 2, 6]) < 0,
  },
  {
    ecosystem: 'npm',
    name: 'serialize-javascript',
    cve: 'CVE-2020-7660',
    fixedIn: '3.1.0',
    summary: 'Remote Code Execution via unsafe serialization < 3.1.0',
    isVulnerable: (v) => compareSemver(v, [3, 1, 0]) < 0,
  },
  {
    ecosystem: 'npm',
    name: 'jquery',
    cve: 'CVE-2020-11022 / CVE-2020-11023',
    fixedIn: '3.5.0',
    summary: 'DOM XSS saat mem-parsing HTML tidak tepercaya di jQuery < 3.5.0',
    isVulnerable: (v) => compareSemver(v, [3, 5, 0]) < 0,
  },
  {
    ecosystem: 'npm',
    name: 'ejs',
    cve: 'CVE-2022-29078',
    fixedIn: '3.1.10',
    summary: 'Server-Side Template Injection / RCE pada ejs < 3.1.10',
    isVulnerable: (v) => compareSemver(v, [3, 1, 10]) < 0,
  },
  {
    ecosystem: 'npm',
    name: 'handlebars',
    cve: 'CVE-2021-23369',
    fixedIn: '4.7.7',
    summary: 'Prototype Pollution hingga Remote Code Execution pada handlebars < 4.7.7',
    isVulnerable: (v) => compareSemver(v, [4, 7, 7]) < 0,
  },
  {
    ecosystem: 'npm',
    name: 'node-fetch',
    cve: 'CVE-2022-0235',
    fixedIn: '2.6.7',
    summary: 'Kebocoran Cookie/Authorization saat redirect lintas origin pada node-fetch < 2.6.7',
    isVulnerable: (v) => compareSemver(v, [2, 6, 7]) < 0,
  },
  {
    ecosystem: 'npm',
    name: 'tar',
    cve: 'CVE-2024-28863',
    fixedIn: '6.2.1',
    summary: 'Arbitrary File Overwrite / DoS saat mengekstrak arsip pada tar < 6.2.1',
    isVulnerable: (v) => compareSemver(v, [6, 2, 1]) < 0,
  },
  {
    ecosystem: 'npm',
    name: 'moment',
    cve: 'CVE-2022-31129',
    fixedIn: '2.29.4',
    summary: 'Inefficient Regular Expression Complexity (ReDoS) pada moment < 2.29.4',
    isVulnerable: (v) => compareSemver(v, [2, 29, 4]) < 0,
  },
  {
    ecosystem: 'npm',
    name: 'ws',
    cve: 'CVE-2024-37890',
    fixedIn: '7.5.10 / 8.17.1',
    summary: 'Denial of Service saat menangani HTTP header berlebih pada ws',
    isVulnerable: (v) =>
      compareSemver(v, [7, 5, 10]) < 0 ||
      (v[0] === 8 && compareSemver(v, [8, 17, 1]) < 0),
  },
  {
    ecosystem: 'composer',
    name: 'guzzlehttp/guzzle',
    cve: 'CVE-2022-31090',
    fixedIn: '7.4.5',
    summary: 'Kebocoran header Authorization saat redirect lintas host pada Guzzle < 7.4.5',
    isVulnerable: (v) => compareSemver(v, [7, 4, 5]) < 0,
  },
  {
    ecosystem: 'composer',
    name: 'phpmailer/phpmailer',
    cve: 'CVE-2021-3603',
    fixedIn: '6.5.0',
    summary: 'Object Injection / kebocoran fungsi validasi pada PHPMailer < 6.5.0',
    isVulnerable: (v) => compareSemver(v, [6, 5, 0]) < 0,
  },
  {
    ecosystem: 'composer',
    name: 'twig/twig',
    cve: 'CVE-2022-39261',
    fixedIn: '3.4.3',
    summary: 'Filesystem Path Traversal pada loader template Twig < 3.4.3',
    isVulnerable: (v) => compareSemver(v, [3, 4, 3]) < 0,
  },
  {
    ecosystem: 'pypi',
    name: 'django',
    cve: 'CVE-2023-36053',
    fixedIn: '4.2.3',
    summary: 'ReDoS / kerentanan keamanan pada Django versi lama (< 4.2.0)',
    isVulnerable: (v) => compareSemver(v, [4, 2, 0]) < 0,
  },
  {
    ecosystem: 'pypi',
    name: 'flask',
    cve: 'CVE-2023-30861',
    fixedIn: '2.3.2',
    summary: 'Kebocoran cookie sesi melalui caching proxy pada Flask < 2.3.2',
    isVulnerable: (v) => compareSemver(v, [2, 3, 2]) < 0,
  },
  {
    ecosystem: 'pypi',
    name: 'pyyaml',
    cve: 'CVE-2020-14343',
    fixedIn: '5.4.0',
    summary: 'Arbitrary Code Execution melalui yaml.load() pada PyYAML < 5.4',
    isVulnerable: (v) => compareSemver(v, [5, 4, 0]) < 0,
  },
  {
    ecosystem: 'pypi',
    name: 'requests',
    cve: 'CVE-2023-32681',
    fixedIn: '2.31.0',
    summary: 'Kebocoran Proxy-Authorization header lintas host pada requests < 2.31.0',
    isVulnerable: (v) => compareSemver(v, [2, 31, 0]) < 0,
  },
];

export function compareSemver(a, b) {
  for (let i = 0; i < 3; i += 1) {
    const diff = (a[i] || 0) - (b[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

export function extractMinSemver(rawSpec = '') {
  const spec = String(rawSpec || '').trim();
  if (!spec) return null;
  if (/^(?:workspace:|file:|link:|portal:|catalog:|patch:|npm:)/i.test(spec)) return null;
  if (/^(?:\*|x|X|latest|next|canary|alpha|beta|dev-)/i.test(spec)) return null;
  const m = /(\d+)\.(\d+)(?:\.(\d+))?/.exec(spec);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), m[3] !== undefined ? Number(m[3]) : 0];
}

export function isUnpinnedOrInsecureSpec(rawSpec = '', ecosystem = 'npm') {
  const spec = String(rawSpec || '').trim();
  if (!spec) return 'versi kosong';
  if (/^workspace:/i.test(spec)) return null;
  if (/^https?:\/\/|^git\+http:\/\//i.test(spec)) {
    return /^http:|^git\+http:/i.test(spec) ? 'URL HTTP tidak terenkripsi' : null;
  }
  if (/^(?:\*|x|X|latest|next|canary|nightly)$/i.test(spec)) {
    return `versi mengambang "${spec}"`;
  }
  if (/^>=?\s*\d+(?:\.\d+){0,2}$/.test(spec)) {
    return `rentang terbuka tanpa batas atas ("${spec}")`;
  }
  if (ecosystem === 'composer' && /^(?:dev-master|dev-main|@dev|\*)$/i.test(spec)) {
    return `branch tidak terkunci ("${spec}")`;
  }
  return null;
}

function findJsonKeyLine(content, keyName) {
  const escaped = keyName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`"${escaped}"\\s*:`);
  const lines = String(content || '').split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (re.test(lines[i])) return i + 1;
  }
  return 1;
}

async function fileExists(p) {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

async function hasAnyLockfile(dirs, lockfileNames) {
  for (const d of dirs) {
    if (!d) continue;
    for (const lf of lockfileNames) {
      if (await fileExists(path.join(d, lf))) return true;
    }
  }
  return false;
}

/**
 * Modul SAST OWASP A03:2025 — Software Supply Chain Failures.
 * Memindai package.json, composer.json, requirements.txt, skrip lifecycle, dan keberadaan lockfile secara lokal.
 */
export async function runSastSupplyChainScanner(resolvedDir, { onFinding } = {}) {
  const findings = [];
  const emit = (finding) => {
    findings.push(finding);
    onFinding?.(finding);
  };

  const manifestPaths = await fg(['**/package.json', '**/composer.json', '**/requirements.txt'], {
    cwd: resolvedDir,
    dot: false,
    onlyFiles: true,
    ignore: DEFAULT_IGNORE_PATTERNS,
    followSymbolicLinks: false,
  });

  if (manifestPaths.length === 0) {
    return findings;
  }

  const parentDir = path.dirname(resolvedDir);
  const suspiciousScripts = [];
  const vulnerableDeps = [];
  const unpinnedDeps = [];
  const missingLockfiles = [];
  let manifestsAudited = 0;

  for (const relRaw of manifestPaths.slice(0, 20)) {
    const relPath = relRaw.replace(/\\/g, '/');
    const absPath = path.join(resolvedDir, relRaw);
    const base = path.basename(relPath).toLowerCase();
    const manifestDir = path.dirname(absPath);

    let content;
    try {
      content = await fs.readFile(absPath, 'utf8');
    } catch {
      continue;
    }

    manifestsAudited += 1;

    if (base === 'package.json') {
      let pkg;
      try {
        pkg = JSON.parse(content);
      } catch {
        continue;
      }

      const scripts = pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
      for (const [scriptName, scriptCmd] of Object.entries(scripts)) {
        if (!LIFECYCLE_SCRIPT_KEYS.has(scriptName) || typeof scriptCmd !== 'string') continue;
        for (const pat of SUSPICIOUS_SCRIPT_PATTERNS) {
          if (pat.regex.test(scriptCmd)) {
            const lineNumber = findJsonKeyLine(content, scriptName);
            suspiciousScripts.push({
              filePath: relPath,
              lineNumber,
              scriptName,
              reason: pat.label,
              snippet: sliceSafeCodeSnippet(content, lineNumber),
            });
            break;
          }
        }
      }

      const allDeps = {
        ...(pkg.dependencies || {}),
        ...(pkg.devDependencies || {}),
      };
      const depEntries = Object.entries(allDeps);

      for (const [depName, rawSpec] of depEntries) {
        if (typeof rawSpec !== 'string') continue;
        const lowerName = depName.toLowerCase();
        const unpinnedReason = isUnpinnedOrInsecureSpec(rawSpec, 'npm');
        if (unpinnedReason) {
          const lineNumber = findJsonKeyLine(content, depName);
          unpinnedDeps.push({
            filePath: relPath,
            lineNumber,
            depName,
            spec: rawSpec,
            reason: unpinnedReason,
            snippet: sliceSafeCodeSnippet(content, lineNumber),
          });
          continue;
        }

        const advisory = KNOWN_VULNERABLE_PACKAGES.find(
          (a) => a.ecosystem === 'npm' && a.name === lowerName
        );
        if (advisory) {
          const semver = extractMinSemver(rawSpec);
          if (semver && advisory.isVulnerable(semver)) {
            const lineNumber = findJsonKeyLine(content, depName);
            vulnerableDeps.push({
              filePath: relPath,
              lineNumber,
              depName,
              spec: rawSpec,
              advisory,
              snippet: sliceSafeCodeSnippet(content, lineNumber),
            });
          }
        }
      }

      if (depEntries.length > 0) {
        const lockExists = await hasAnyLockfile([manifestDir, resolvedDir, parentDir], JS_LOCKFILES);
        if (!lockExists) {
          missingLockfiles.push({
            filePath: relPath,
            lineNumber: 1,
            expected: 'package-lock.json / yarn.lock / pnpm-lock.yaml',
            snippet: sliceSafeCodeSnippet(content, 1, 3),
          });
        }
      }
    } else if (base === 'composer.json') {
      let comp;
      try {
        comp = JSON.parse(content);
      } catch {
        continue;
      }

      const compScripts = comp.scripts && typeof comp.scripts === 'object' ? comp.scripts : {};
      for (const [scriptName, rawCmd] of Object.entries(compScripts)) {
        if (!LIFECYCLE_SCRIPT_KEYS.has(scriptName)) continue;
        const cmds = Array.isArray(rawCmd) ? rawCmd : typeof rawCmd === 'string' ? [rawCmd] : [];
        for (const cmd of cmds) {
          if (typeof cmd !== 'string') continue;
          const hit = SUSPICIOUS_SCRIPT_PATTERNS.find((pat) => pat.regex.test(cmd));
          if (hit) {
            const lineNumber = findJsonKeyLine(content, scriptName);
            suspiciousScripts.push({
              filePath: relPath,
              lineNumber,
              scriptName,
              reason: hit.label,
              snippet: sliceSafeCodeSnippet(content, lineNumber),
            });
            break;
          }
        }
      }

      const allDeps = {
        ...(comp.require || {}),
        ...(comp['require-dev'] || {}),
      };
      const depEntries = Object.entries(allDeps).filter(
        ([k]) => k !== 'php' && !k.startsWith('ext-')
      );

      for (const [depName, rawSpec] of depEntries) {
        if (typeof rawSpec !== 'string') continue;
        const lowerName = depName.toLowerCase();
        const unpinnedReason = isUnpinnedOrInsecureSpec(rawSpec, 'composer');
        if (unpinnedReason) {
          const lineNumber = findJsonKeyLine(content, depName);
          unpinnedDeps.push({
            filePath: relPath,
            lineNumber,
            depName,
            spec: rawSpec,
            reason: unpinnedReason,
            snippet: sliceSafeCodeSnippet(content, lineNumber),
          });
          continue;
        }

        const advisory = KNOWN_VULNERABLE_PACKAGES.find(
          (a) => a.ecosystem === 'composer' && a.name === lowerName
        );
        if (advisory) {
          const semver = extractMinSemver(rawSpec);
          if (semver && advisory.isVulnerable(semver)) {
            const lineNumber = findJsonKeyLine(content, depName);
            vulnerableDeps.push({
              filePath: relPath,
              lineNumber,
              depName,
              spec: rawSpec,
              advisory,
              snippet: sliceSafeCodeSnippet(content, lineNumber),
            });
          }
        }
      }

      if (depEntries.length > 0) {
        const lockExists = await hasAnyLockfile([manifestDir, resolvedDir, parentDir], PHP_LOCKFILES);
        if (!lockExists) {
          missingLockfiles.push({
            filePath: relPath,
            lineNumber: 1,
            expected: 'composer.lock',
            snippet: sliceSafeCodeSnippet(content, 1, 3),
          });
        }
      }
    } else if (base === 'requirements.txt') {
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i += 1) {
        const rawLine = lines[i].split('#')[0].trim();
        if (!rawLine || rawLine.startsWith('-')) continue;
        const lineNumber = i + 1;
        const match = /^([A-Za-z0-9_.-]+)\s*(.*)$/.exec(rawLine);
        if (!match) continue;
        const pkgName = match[1].toLowerCase();
        const constraint = (match[2] || '').trim();

        if (!constraint || !/(?:==|~=)/.test(constraint)) {
          unpinnedDeps.push({
            filePath: relPath,
            lineNumber,
            depName: match[1],
            spec: constraint || '(tanpa versi)',
            reason: constraint ? `versi tidak dikunci eksak ("${constraint}")` : 'tanpa pin versi (==)',
            snippet: sliceSafeCodeSnippet(content, lineNumber),
          });
        }

        const advisory = KNOWN_VULNERABLE_PACKAGES.find(
          (a) => a.ecosystem === 'pypi' && a.name === pkgName
        );
        if (advisory) {
          const semver = extractMinSemver(constraint);
          if (semver && advisory.isVulnerable(semver)) {
            vulnerableDeps.push({
              filePath: relPath,
              lineNumber,
              depName: match[1],
              spec: constraint,
              advisory,
              snippet: sliceSafeCodeSnippet(content, lineNumber),
            });
          }
        }
      }
    }
  }

  // Emit temuan terstruktur OWASP A03:2025
  for (const item of suspiciousScripts.slice(0, 2)) {
    emit(
      createFinding({
        rule_code: 'SAST_A03_SUSPICIOUS_LIFECYCLE_SCRIPT',
        owasp_category: CATEGORY,
        detection_source: 'SAST',
        status_badge: 'PERINGATAN',
        severity: 'CRITICAL',
        check_title: `[SAST] Skrip Instalasi Mencurigakan (${item.scriptName}) di ${item.filePath}:${item.lineNumber}`,
        technical_detail: `Manifest "${item.filePath}" baris ${item.lineNumber} menjalankan pola berbahaya (${item.reason}) pada lifecycle script "${item.scriptName}". Risiko eksekusi kode berbahaya saat npm/composer install.`,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.filePath}:${item.lineNumber} -> ${item.scriptName} (${item.reason})`,
      })
    );
  }

  for (const item of vulnerableDeps.slice(0, 4)) {
    emit(
      createFinding({
        rule_code: 'SAST_A03_VULNERABLE_DEPENDENCY',
        owasp_category: CATEGORY,
        detection_source: 'SAST',
        status_badge: 'PERINGATAN',
        severity: 'HIGH',
        check_title: `[SAST] Dependensi Rentan CVE (${item.depName}@${item.spec}) di ${item.filePath}:${item.lineNumber}`,
        technical_detail: `Paket "${item.depName}" versi "${item.spec}" pada "${item.filePath}" baris ${item.lineNumber} terdampak ${item.advisory.cve}: ${item.advisory.summary}. Disarankan upgrade minimal ke versi ${item.advisory.fixedIn}.`,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.depName}@${item.spec} -> ${item.advisory.cve} (fix >= ${item.advisory.fixedIn})`,
      })
    );
  }

  for (const item of unpinnedDeps.slice(0, 3)) {
    emit(
      createFinding({
        rule_code: 'SAST_A03_UNPINNED_DEPENDENCY',
        owasp_category: CATEGORY,
        detection_source: 'SAST',
        status_badge: 'PERINGATAN',
        severity: 'MEDIUM',
        check_title: `[SAST] Versi Dependensi Tidak Terkunci (${item.depName}) di ${item.filePath}:${item.lineNumber}`,
        technical_detail: `Dependensi "${item.depName}" di "${item.filePath}" baris ${item.lineNumber} menggunakan ${item.reason}. Versi mengambang atau protokol HTTP rentan terhadap serangan rantai pasok (supply chain).`,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.depName}: ${item.spec} (${item.reason})`,
      })
    );
  }

  for (const item of missingLockfiles.slice(0, 1)) {
    emit(
      createFinding({
        rule_code: 'SAST_A03_MISSING_LOCKFILE',
        owasp_category: CATEGORY,
        detection_source: 'SAST',
        status_badge: 'PERINGATAN',
        severity: 'MEDIUM',
        check_title: `[SAST] Lockfile Dependensi Tidak Ditemukan (${item.filePath})`,
        technical_detail: `Proyek mendeklarasikan dependensi di "${item.filePath}" namun tidak memiliki ${item.expected}. Tanpa lockfile, instalasi di lingkungan lain dapat menarik versi paket berbeda secara diam-diam.`,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.filePath} -> tidak ada ${item.expected}`,
      })
    );
  }

  if (
    manifestsAudited > 0 &&
    suspiciousScripts.length === 0 &&
    vulnerableDeps.length === 0 &&
    unpinnedDeps.length === 0 &&
    missingLockfiles.length === 0
  ) {
    emit(
      createFinding({
        rule_code: 'SAST_A03_SUPPLY_CHAIN_MANIFEST',
        owasp_category: CATEGORY,
        detection_source: 'SAST',
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: '[SAST] Manifest Dependensi & Lockfile Aman (OWASP A03:2025)',
        technical_detail: `Audit ${manifestsAudited} file manifest proyek tidak menemukan versi wildcard (* / latest), dependensi CVE kritis, skrip lifecycle berbahaya, maupun ketiadaan lockfile.`,
        target_origin: 'sast://supply-chain',
      })
    );
  }

  return findings;
}
