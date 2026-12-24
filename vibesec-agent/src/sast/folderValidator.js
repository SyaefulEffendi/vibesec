import fs from 'node:fs/promises';
import path from 'node:path';
import fg from 'fast-glob';
import ignore from 'ignore';

/**
 * Smart Folder Exclusion ketat (PRD v3.0.0 — FR-SAST-01 & Aturan #2):
 * Wajib mengabaikan node_modules, vendor, .git, dist, build, .next, aset biner, dll.
 */
export const DEFAULT_IGNORE_PATTERNS = [
  '**/node_modules/**',
  '**/vendor/**',
  '**/.git/**',
  '**/dist/**',
  '**/build/**',
  '**/.next/**',
  '**/.nuxt/**',
  '**/.vite/**',
  '**/storage/**',
  '**/coverage/**',
  '**/public/build/**',
  '**/*.min.js',
  '**/*.min.css',
  '**/*.map',
  '**/package-lock.json',
  '**/yarn.lock',
  '**/pnpm-lock.yaml',
  '**/composer.lock',
];

const SOURCE_FILE_GLOBS = [
  '**/*.js',
  '**/*.jsx',
  '**/*.mjs',
  '**/*.cjs',
  '**/*.ts',
  '**/*.tsx',
  '**/*.vue',
  '**/*.php',
  '**/*.blade.php',
  '**/*.py',
  '**/*.html',
  '**/.env',
];

const MAX_SOURCE_FILES = 500;
const MAX_FILE_BYTES = 250 * 1024; // 250 KB per file

const PROJECT_MARKERS = [
  'package.json',
  'composer.json',
  'index.html',
  'index.php',
  'requirements.txt',
  'artisan',
  'vite.config.js',
  'vite.config.ts',
];

async function fileExists(p) {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

async function detectTechStack(rootDir) {
  const tags = new Set();

  // Cek package.json di root atau sub-folder umum (frontend/backend/client/server)
  const pkgCandidates = [
    path.join(rootDir, 'package.json'),
    path.join(rootDir, 'frontend', 'package.json'),
    path.join(rootDir, 'backend', 'package.json'),
    path.join(rootDir, 'client', 'package.json'),
    path.join(rootDir, 'server', 'package.json'),
  ];

  for (const pkgPath of pkgCandidates) {
    if (!(await fileExists(pkgPath))) continue;
    try {
      const raw = JSON.parse(await fs.readFile(pkgPath, 'utf8'));
      const deps = { ...(raw.dependencies || {}), ...(raw.devDependencies || {}) };
      if (deps.next) tags.add('Next.js');
      else if (deps.react) tags.add('React');
      if (deps.vue) tags.add('Vue');
      if (deps.vite) tags.add('Vite');
      if (deps.express) tags.add('Express.js');
      if (deps.fastify) tags.add('Fastify');
      if (deps['@prisma/client'] || deps.prisma) tags.add('Prisma');
    } catch {
      // Abaikan package.json yang tidak valid
    }
  }

  if (await fileExists(path.join(rootDir, 'artisan'))) {
    tags.add('Laravel');
  } else if (await fileExists(path.join(rootDir, 'composer.json'))) {
    tags.add('PHP');
  }
  if (await fileExists(path.join(rootDir, 'requirements.txt'))) {
    tags.add('Python');
  }

  return tags.size > 0 ? Array.from(tags).join(' + ') : 'Web Project';
}

/**
 * Validasi direktori proyek lokal sebelum Local SAST dijalankan (FR-CONN-02).
 */
export async function validateProjectFolder(rawDirPath) {
  if (!rawDirPath || !String(rawDirPath).trim()) {
    return { valid: false, error: 'Path folder proyek lokal kosong.' };
  }

  const resolvedDir = path.resolve(String(rawDirPath).trim());
  let stat;
  try {
    stat = await fs.stat(resolvedDir);
  } catch {
    return {
      valid: false,
      error: `Folder proyek "${resolvedDir}" tidak ditemukan di laptop ini.`,
    };
  }

  if (!stat.isDirectory()) {
    return {
      valid: false,
      error: `Path "${resolvedDir}" bukan direktori folder proyek.`,
    };
  }

  // Cek marker di root atau 1 level subfolder (mendukung struktur monorepo frontend/ + backend/)
  let markerFound = false;
  for (const marker of PROJECT_MARKERS) {
    if (await fileExists(path.join(resolvedDir, marker))) {
      markerFound = true;
      break;
    }
  }

  if (!markerFound) {
    const entries = await fs.readdir(resolvedDir, { withFileTypes: true }).catch(() => []);
    for (const ent of entries) {
      if (!ent.isDirectory() || ent.name.startsWith('.') || ent.name === 'node_modules') continue;
      for (const marker of PROJECT_MARKERS) {
        if (await fileExists(path.join(resolvedDir, ent.name, marker))) {
          markerFound = true;
          break;
        }
      }
      if (markerFound) break;
    }
  }

  if (!markerFound) {
    return {
      valid: false,
      error:
        'Tidak ditemukan file penanda proyek web (package.json, composer.json, index.html, index.php, atau requirements.txt) pada folder tersebut.',
    };
  }

  const detectedStack = await detectTechStack(resolvedDir);
  return {
    valid: true,
    resolvedDir,
    detectedStack,
  };
}

/**
 * Mengumpulkan daftar file kode sumber yang aman dipindai (skip node_modules, vendor, .git, biner, dan aturan .gitignore).
 */
export async function collectProjectSourceFiles(resolvedDir) {
  const ig = ignore();
  const gitignorePath = path.join(resolvedDir, '.gitignore');
  if (await fileExists(gitignorePath)) {
    const content = await fs.readFile(gitignorePath, 'utf8').catch(() => '');
    ig.add(content);
  }

  const matched = await fg(SOURCE_FILE_GLOBS, {
    cwd: resolvedDir,
    dot: true,
    onlyFiles: true,
    ignore: DEFAULT_IGNORE_PATTERNS,
    followSymbolicLinks: false,
  });

  const files = [];
  for (const relPath of matched) {
    if (files.length >= MAX_SOURCE_FILES) break;
    const normalizedRel = relPath.replace(/\\/g, '/');

    // Hormati .gitignore kecuali .env root (hanya untuk cek APP_DEBUG=true, tanpa pernah membaca/mengirim isi rahasia)
    const isEnvFile = /(^|\/)\.env$/i.test(normalizedRel);
    if (!isEnvFile && ig.ignores(normalizedRel)) continue;

    const absPath = path.join(resolvedDir, relPath);
    try {
      const st = await fs.stat(absPath);
      if (st.size === 0 || st.size > MAX_FILE_BYTES) continue;
      const content = await fs.readFile(absPath, 'utf8');
      // Lewati file yang tampak seperti biner (mengandung null byte)
      if (content.includes('\u0000')) continue;
      files.push({
        relPath: normalizedRel,
        absPath,
        content,
        ext: path.extname(normalizedRel).toLowerCase(),
        isEnvFile,
      });
    } catch {
      // Lewati file yang tidak bisa dibaca
    }
  }

  return files;
}
