import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { assertLocalhostOrigin } from '../guards/originGuard.js';

const execFileAsync = promisify(execFile);

const GENERIC_TITLE_STOPWORDS = new Set([
  'app',
  'web',
  'website',
  'site',
  'page',
  'home',
  'index',
  'welcome',
  'document',
  'untitled',
  'localhost',
  'project',
  'system',
  'sistem',
  'aplikasi',
  'dashboard',
  'admin',
  'login',
  'react',
  'vite',
  'vue',
  'next',
  'nuxt',
  'laravel',
  'express',
  'node',
  'the',
  'and',
  'for',
  'with',
  'dan',
  'untuk',
  'yang',
  'dari',
  'demo',
  'test',
  'uji',
]);

function normalizePath(p) {
  return path.resolve(p).replace(/\\/g, '/').toLowerCase().replace(/\/+$/, '');
}

function isSameOrNestedPath(pathA, pathB) {
  const a = normalizePath(pathA);
  const b = normalizePath(pathB);
  return a === b || a.startsWith(`${b}/`) || b.startsWith(`${a}/`);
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

function tokenizeMeaningful(text) {
  return Array.from(
    new Set(
      String(text || '')
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, ' ')
        .split(/\s+/)
        .filter((w) => w.length >= 3 && !GENERIC_TITLE_STOPWORDS.has(w))
    )
  );
}

function extractPrimaryBrandToken(title) {
  const head = String(title || '')
    .split(/[—–\-|·:]/)[0]
    .trim();
  const tokens = tokenizeMeaningful(head);
  return tokens[0] || '';
}

async function inspectLiveTarget(targetUrl) {
  assertLocalhostOrigin(targetUrl);
  const res = await fetch(targetUrl, {
    method: 'GET',
    headers: { Accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8' },
    redirect: 'follow',
    signal: AbortSignal.timeout(4000),
  });

  const contentType = res.headers.get('content-type') || '';
  const poweredBy = res.headers.get('x-powered-by') || '';
  const serverHeader = res.headers.get('server') || '';
  const setCookie =
    typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie().join('; ')
      : res.headers.get('set-cookie') || '';

  const body = (await res.text().catch(() => '')).slice(0, 150_000);
  const isHtml = /text\/html/i.test(contentType) || /<!doctype html|<html\b/i.test(body);

  const liveTitle = isHtml ? extractTitleFromHtml(body) : '';

  // Deteksi entry script Vite dev (/src/main.jsx, /src/main.tsx, dll.)
  const liveViteEntries = [];
  const scriptRegex = /<script[^>]+src=["'](\/src\/[^"'?]+)["']/gi;
  let m;
  while ((m = scriptRegex.exec(body)) !== null) {
    liveViteEntries.push(m[1].replace(/^\/+/, '').toLowerCase());
  }

  const liveIsVite = /\/@vite\/client/i.test(body) || liveViteEntries.length > 0;
  const liveIsNext = /\/_next\/static\/|__NEXT_DATA__/i.test(body);
  const liveIsNuxt = /\/_nuxt\/|__NUXT__/i.test(body);
  const liveIsLaravel = /laravel_session/i.test(setCookie);
  const liveIsPhp =
    /php/i.test(poweredBy) ||
    /php/i.test(serverHeader) ||
    /PHPSESSID|laravel_session/i.test(setCookie);

  return {
    status: res.status,
    isHtml,
    contentType,
    poweredBy,
    serverHeader,
    liveTitle,
    liveViteEntries,
    liveIsVite,
    liveIsNext,
    liveIsNuxt,
    liveIsLaravel,
    liveIsPhp,
    body,
  };
}

/**
 * Layer OS (Windows): cek apakah proses yang listening di port target memiliki argumen path
 * proyek yang eksplisit menunjuk ke folder berbeda (mengabaikan runtime umum & hoisted node_modules).
 */
async function inspectListeningProcessPath(port) {
  if (process.platform !== 'win32' || !port) return null;

  try {
    const psScript = `
      $conn = Get-NetTCPConnection -LocalPort ${Number(port)} -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
      if (-not $conn) { exit 0 }
      $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$($conn.OwningProcess)" -ErrorAction SilentlyContinue
      if (-not $proc) { exit 0 }
      $parent = if ($proc.ParentProcessId) { Get-CimInstance Win32_Process -Filter "ProcessId=$($proc.ParentProcessId)" -ErrorAction SilentlyContinue } else { $null }
      @{ name = $proc.Name; cmd = $proc.CommandLine; parentCmd = $parent.CommandLine } | ConvertTo-Json -Compress
    `;

    const { stdout } = await execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', psScript],
      { timeout: 3000, windowsHide: true }
    );

    const trimmed = String(stdout || '').trim();
    if (!trimmed) return null;
    const info = JSON.parse(trimmed);
    const combinedCmd = `${info.cmd || ''} ${info.parentCmd || ''}`;

    // Abaikan server terpusat / container (Apache Laragon, Nginx, Docker)
    if (/(httpd|nginx|apache|docker|com\.docker|wslrelay)/i.test(info.name || '')) {
      return null;
    }

    // Cari path absolut Windows yang menunjuk ke file/folder proyek (bukan runtime OS / node_modules)
    const winPathRegex = /([A-Za-z]:\\[^"'<>|\r\n]+?\.(?:js|mjs|cjs|ts|php|py|artisan)|[A-Za-z]:\\[^"'<>|\r\n]+?\\artisan\b)/gi;
    let match;
    while ((match = winPathRegex.exec(combinedCmd)) !== null) {
      const candidate = match[1].trim();
      if (
        /\\(program files|windows|appdata|laragon\\bin|xampp|node_modules|nodejs)\\/i.test(candidate)
      ) {
        continue;
      }
      return path.dirname(candidate);
    }
    return null;
  } catch {
    return null;
  }
}

async function collectFolderFingerprint(resolvedDir, files, detectedStack) {
  const hasPhpFiles = files.some((f) => f.ext === '.php' || f.relPath.endsWith('.blade.php'));
  const hasArtisan = await fs
    .access(path.join(resolvedDir, 'artisan'))
    .then(() => true)
    .catch(() => false);
  const hasComposer = await fs
    .access(path.join(resolvedDir, 'composer.json'))
    .then(() => true)
    .catch(() => false);

  const pkgPaths = [
    path.join(resolvedDir, 'package.json'),
    path.join(resolvedDir, 'frontend', 'package.json'),
    path.join(resolvedDir, 'backend', 'package.json'),
    path.join(resolvedDir, 'client', 'package.json'),
    path.join(resolvedDir, 'server', 'package.json'),
    path.join(resolvedDir, 'web', 'package.json'),
  ];

  let hasPackageJson = false;
  const appNames = new Set([path.basename(resolvedDir)]);

  for (const pkgPath of pkgPaths) {
    try {
      const raw = JSON.parse(await fs.readFile(pkgPath, 'utf8'));
      hasPackageJson = true;
      if (raw?.name) appNames.add(String(raw.name));
    } catch {
      // tidak ada / tidak valid
    }
  }

  if (hasComposer) {
    try {
      const comp = JSON.parse(await fs.readFile(path.join(resolvedDir, 'composer.json'), 'utf8'));
      if (comp?.name) appNames.add(String(comp.name));
    } catch {
      // ignore
    }
  }

  // Ambil APP_NAME dari .env (hanya nama tampilan aplikasi, bukan secret!)
  const envFiles = files.filter((f) => f.isEnvFile);
  for (const ef of envFiles) {
    const appNameMatch = ef.content.match(/^\s*(?:APP_NAME|VITE_APP_NAME)\s*=\s*["']?([^"'\r\n#]+)["']?/m);
    if (appNameMatch?.[1]) {
      appNames.add(appNameMatch[1].trim());
    }
  }

  // Kumpulkan semua <title> statis dari HTML / Blade / PHP / Layout JSX-TSX
  const staticTitles = [];
  const indexHtmlTitles = [];
  let hasDynamicTitle = false;

  for (const f of files) {
    if (!/\.(html|php|jsx|tsx|vue|ejs|hbs|twig)$/i.test(f.relPath)) continue;
    const isIndexHtml = /(^|\/)index\.html$/i.test(f.relPath);
    const rawMatches = f.content.match(/<title[^>]*>[\s\S]*?<\/title>/gi) || [];
    for (const rawTag of rawMatches) {
      const isDynamic = /\{\{|\<\?php|<%|\{[^}]*\}|%[A-Z0-9_]+%/i.test(rawTag);
      if (isDynamic) {
        hasDynamicTitle = true;
      }
      const cleaned = extractTitleFromHtml(rawTag);
      if (cleaned) {
        staticTitles.push(cleaned);
        if (isIndexHtml && !isDynamic) {
          indexHtmlTitles.push(cleaned);
        }
      }
    }

    // Next.js metadata title: export const metadata = { title: '...' }
    const nextMeta = f.content.match(/\bmetadata\s*=\s*\{[\s\S]{0,250}?title\s*:\s*['"`]([^'"`]{2,120})['"`]/);
    if (nextMeta?.[1]) staticTitles.push(nextMeta[1].trim());
  }

  const stackLower = String(detectedStack || '').toLowerCase();
  return {
    hasPhp: hasPhpFiles || hasArtisan || hasComposer,
    hasLaravel: hasArtisan || stackLower.includes('laravel'),
    hasPackageJson,
    hasVite:
      stackLower.includes('vite') ||
      files.some((f) => /(^|\/)vite\.config\.(js|ts|mjs|cjs)$/i.test(f.relPath)),
    hasNext:
      stackLower.includes('next') ||
      files.some((f) => /(^|\/)next\.config\.(js|ts|mjs|cjs)$/i.test(f.relPath)),
    hasVue: stackLower.includes('vue') || files.some((f) => f.ext === '.vue'),
    staticTitles: Array.from(new Set(staticTitles)),
    indexHtmlTitles: Array.from(new Set(indexHtmlTitles)),
    hasDynamicTitle,
    appNames: Array.from(appNames),
    relPathsLower: files.map((f) => f.relPath.toLowerCase()),
  };
}

/**
 * Memverifikasi kecocokan fingerprint folder (baik dari disk maupun dari browser Zero-Upload SAST)
 * terhadap aplikasi web yang sedang berjalan pada targetUrl.
 */
export async function verifyFingerprintMatchesTarget({
  targetUrl,
  fingerprint,
  resolvedDir = null,
  files = [],
}) {
  const fp = fingerprint || {};
  const folderName = fp.folderName || (resolvedDir ? path.basename(resolvedDir) : 'folder-proyek');
  const detectedStack = fp.detectedStack || 'Web Project';
  const staticTitles = Array.isArray(fp.staticTitles) ? fp.staticTitles : [];
  const indexHtmlTitles = Array.isArray(fp.indexHtmlTitles) ? fp.indexHtmlTitles : [];
  const appNames = Array.isArray(fp.appNames) ? fp.appNames : [folderName];
  const relPathsLower = Array.isArray(fp.relPathsLower) ? fp.relPathsLower : [];

  let targetPort = null;
  try {
    const parsed = new URL(targetUrl);
    targetPort = Number(parsed.port || (parsed.protocol === 'https:' ? 443 : 80));
  } catch {
    targetPort = null;
  }

  const [live, processProjectDir] = await Promise.all([
    inspectLiveTarget(targetUrl).catch(() => null),
    resolvedDir ? inspectListeningProcessPath(targetPort) : Promise.resolve(null),
  ]);

  // 1. Cek OS Listening Process Path (jika resolvedDir lokal tersedia & proses eksplisit menunjuk folder proyek lain)
  if (resolvedDir && processProjectDir && !isSameOrNestedPath(processProjectDir, resolvedDir)) {
    return {
      matched: false,
      reason: `Folder SAST tidak cocok dengan target ${targetUrl}! Server pada port ${targetPort} berjalan dari "${processProjectDir}", sedangkan folder --dir mengarah ke "${resolvedDir}".`,
      details: { processProjectDir, resolvedDir },
    };
  }

  if (!live) {
    return { matched: true, reason: 'Verifikasi HTTP dilewati (target tidak mengirim halaman HTML).' };
  }

  // 2. Cek Kontradiksi Tech Stack (Runtime vs Kode Sumber)
  if (live.liveIsPhp && !fp.hasPhp) {
    return {
      matched: false,
      reason: `Folder SAST tidak cocok dengan target ${targetUrl}! Server lokal berjalan menggunakan PHP${live.liveIsLaravel ? '/Laravel' : ''}, sedangkan folder "${folderName}" tidak mengandung kode PHP/Laravel (terdeteksi: ${detectedStack}).`,
      details: { liveStack: live.liveIsLaravel ? 'Laravel/PHP' : 'PHP', folderStack: detectedStack },
    };
  }

  if (live.liveIsVite && !fp.hasVite && !fp.hasPackageJson) {
    return {
      matched: false,
      reason: `Folder SAST tidak cocok dengan target ${targetUrl}! Server lokal berjalan menggunakan Vite (JavaScript/React/Vue), sedangkan folder "${folderName}" terdeteksi sebagai ${detectedStack} tanpa proyek Vite/Node.js.`,
      details: { liveStack: 'Vite', folderStack: detectedStack },
    };
  }

  if (live.liveIsNext && !fp.hasNext) {
    return {
      matched: false,
      reason: `Folder SAST tidak cocok dengan target ${targetUrl}! Server lokal berjalan menggunakan Next.js, sedangkan folder "${folderName}" bukan proyek Next.js (terdeteksi: ${detectedStack}).`,
      details: { liveStack: 'Next.js', folderStack: detectedStack },
    };
  }

  if (live.liveIsNuxt && !fp.hasVue) {
    return {
      matched: false,
      reason: `Folder SAST tidak cocok dengan target ${targetUrl}! Server lokal berjalan menggunakan Nuxt/Vue, sedangkan folder "${folderName}" bukan proyek Vue/Nuxt (terdeteksi: ${detectedStack}).`,
      details: { liveStack: 'Nuxt', folderStack: detectedStack },
    };
  }

  // 3. Cek Entry Script Vite Dev (/src/main.jsx, /src/main.tsx, dll.)
  if (live.liveViteEntries.length > 0 && relPathsLower.length > 0) {
    const anyEntryExists = live.liveViteEntries.some((entry) =>
      relPathsLower.some((rel) => rel === entry || rel.endsWith(`/${entry}`))
    );
    if (!anyEntryExists) {
      return {
        matched: false,
        reason: `Folder SAST tidak cocok dengan target ${targetUrl}! Halaman target memuat modul Vite "${live.liveViteEntries[0]}", tetapi file tersebut tidak ditemukan di dalam folder "${folderName}" (${detectedStack}).`,
        details: { expectedEntry: live.liveViteEntries[0], folderStack: detectedStack },
      };
    }
  }

  // 4. Cek Kecocokan Judul Halaman (<title>) & Identitas Aplikasi
  if (live.isHtml && live.liveTitle) {
    const liveTitleLower = live.liveTitle.toLowerCase();
    const liveTokens = tokenizeMeaningful(live.liveTitle);
    const livePrimaryBrand = extractPrimaryBrandToken(live.liveTitle);

    // 4a. Untuk SPA Vite dengan index.html statis, <title> index.html WAJIB cocok persis dengan live <title>
    if (live.liveIsVite && indexHtmlTitles.length > 0) {
      const exactIndexMatch = indexHtmlTitles.some((t) => t.toLowerCase() === liveTitleLower);
      if (exactIndexMatch) {
        return { matched: true, reason: `Judul index.html cocok persis ("${live.liveTitle}").` };
      }
      return {
        matched: false,
        reason: `Folder SAST tidak cocok dengan target ${targetUrl}! Aplikasi berjalan berjudul "${live.liveTitle}", sedangkan index.html di folder "${folderName}" berjudul "${indexHtmlTitles.join('", "')}". Pilih folder proyek yang sedang berjalan di ${targetUrl}.`,
        details: {
          liveTitle: live.liveTitle,
          folderTitles: indexHtmlTitles,
          folderStack: detectedStack,
        },
      };
    }

    // 4b. Apakah judul lengkap live persis sama dengan salah satu <title> di folder?
    const exactTitleMatch = staticTitles.some(
      (t) => t.toLowerCase() === liveTitleLower || liveTitleLower.includes(t.toLowerCase()) || t.toLowerCase().includes(liveTitleLower)
    );

    if (exactTitleMatch) {
      return { matched: true, reason: `Judul halaman cocok ("${live.liveTitle}").` };
    }

    // 4c. Kumpulkan semua token dari <title> folder + APP_NAME + package.json/composer.json name
    const folderTitleTokens = new Set([
      ...staticTitles.flatMap((t) => tokenizeMeaningful(t)),
      ...appNames.flatMap((n) => tokenizeMeaningful(n)),
    ]);

    const overlapTokens = liveTokens.filter((t) => folderTitleTokens.has(t));
    const brandMatchesFolder =
      Boolean(livePrimaryBrand) &&
      (folderTitleTokens.has(livePrimaryBrand) ||
        files.some((f) => f.content.toLowerCase().includes(livePrimaryBrand)));

    const hasComparableFolderTitle = staticTitles.length > 0 || !fp.hasDynamicTitle;

    if (liveTokens.length > 0 && hasComparableFolderTitle) {
      const overlapRatio = overlapTokens.length / liveTokens.length;

      if (overlapTokens.length === 0 || (!brandMatchesFolder && overlapRatio < 0.5)) {
        const folderTitlePreview =
          staticTitles.slice(0, 2).join('", "') ||
          appNames.slice(0, 2).join(', ') ||
          folderName;
        return {
          matched: false,
          reason: `Folder SAST tidak cocok dengan target ${targetUrl}! Aplikasi berjalan berjudul "${live.liveTitle}", sedangkan folder "${folderName}" (${detectedStack}) tidak memiliki kecocokan judul maupun identitas kode (terdeteksi di folder: "${folderTitlePreview}"). Pilih folder proyek yang sedang berjalan di ${targetUrl}.`,
          details: {
            liveTitle: live.liveTitle,
            folderTitles: staticTitles,
            folderStack: detectedStack,
          },
        };
      }
    }
  }

  return { matched: true, reason: `Folder "${folderName}" terverifikasi cocok dengan ${targetUrl}.` };
}

/**
 * Memverifikasi apakah folder proyek lokal (--dir) benar-benar cocok dengan aplikasi web
 * yang sedang berjalan pada targetUrl (mencegah audit SAST lintas-proyek yang tidak nyambung).
 */
export async function verifyProjectMatchesTarget({
  targetUrl,
  resolvedDir,
  detectedStack,
  files,
}) {
  const fp = await collectFolderFingerprint(resolvedDir, files, detectedStack);
  return verifyFingerprintMatchesTarget({
    targetUrl,
    fingerprint: {
      ...fp,
      folderName: path.basename(resolvedDir),
      detectedStack,
    },
    resolvedDir,
    files,
  });
}
