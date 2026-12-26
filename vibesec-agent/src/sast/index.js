import { extractOwaspShortCode } from '../owaspRules/findingFactory.js';
import { runSastAstScanner } from './astScanner.js';
import { runSastDataIntegrityScanner } from './dataIntegrityScanner.js';
import { collectProjectSourceFiles, validateProjectFolder } from './folderValidator.js';
import { runSastLoggingAuditScanner } from './loggingAuditScanner.js';
import { verifyProjectMatchesTarget } from './projectMatcher.js';
import { extractProjectRoutes } from './routeExtractor.js';
import { runSastSecretScanner } from './secretScanner.js';
import { runSastSupplyChainScanner } from './supplyChainScanner.js';

/**
 * Pra-validasi cepat folder Local SAST sebelum Playwright dimulai:
 * 1. Validasi eksistensi direktori & penanda proyek web.
 * 2. Verifikasi kecocokan folder (--dir) dengan aplikasi web yang berjalan di targetUrl.
 */
export async function preflightLocalSastFolder({
  projectDir,
  targetUrl,
  forceDir = false,
}) {
  const validation = await validateProjectFolder(projectDir);
  if (!validation.valid) {
    return {
      ok: false,
      code: 'INVALID_PROJECT_DIR',
      error: validation.error,
    };
  }

  const files = await collectProjectSourceFiles(validation.resolvedDir);

  if (!forceDir && targetUrl) {
    const matchRes = await verifyProjectMatchesTarget({
      targetUrl,
      resolvedDir: validation.resolvedDir,
      detectedStack: validation.detectedStack,
      files,
    });
    if (!matchRes.matched) {
      return {
        ok: false,
        code: 'PROJECT_TARGET_MISMATCH',
        error: matchRes.reason,
        details: matchRes.details || null,
      };
    }
    return {
      ok: true,
      validation,
      files,
      matchReason: matchRes.reason,
    };
  }

  return {
    ok: true,
    validation,
    files,
    matchReason: forceDir ? 'Verifikasi kecocokan folder dilewati (--force-dir).' : 'OK',
  };
}

/**
 * Orkestrator Local SAST / White-Box Code Analysis (v3.0.0 — Zero-Upload Privacy).
 * Membaca direktori proyek secara lokal, melewati node_modules/vendor/.git,
 * menjalankan AST (DFS) + Regex + Shannon Entropy, dan hanya memotong +-4 baris tersensor.
 */
export async function runLocalSastScan({
  projectDir,
  preloadedValidation = null,
  preloadedFiles = null,
  onFinding,
  onLog,
}) {
  const startedAt = Date.now();
  const validation = preloadedValidation || (await validateProjectFolder(projectDir));

  if (!validation.valid) {
    onLog?.({ level: 'warn', message: `SAST dilewati: ${validation.error}` });
    return {
      ok: false,
      error: validation.error,
      detectedStack: null,
      filesScanned: 0,
      durationMs: Date.now() - startedAt,
      routes: { pageRoutes: [], apiRoutes: [] },
      findings: [],
    };
  }

  onLog?.({
    level: 'info',
    message: `Local SAST: memindai "${validation.resolvedDir}" (stack: ${validation.detectedStack})...`,
  });

  const files = preloadedFiles || (await collectProjectSourceFiles(validation.resolvedDir));
  const routes = extractProjectRoutes(files);

  const allSastFindings = [];
  const handleFinding = (finding) => {
    allSastFindings.push(finding);
    onFinding?.(finding, extractOwaspShortCode(finding.owasp_category));
  };

  runSastSecretScanner(files, { onFinding: handleFinding });
  runSastAstScanner(files, { onFinding: handleFinding });
  runSastDataIntegrityScanner(files, { onFinding: handleFinding });
  runSastLoggingAuditScanner(files, { onFinding: handleFinding });
  await runSastSupplyChainScanner(validation.resolvedDir, { onFinding: handleFinding });

  const durationMs = Date.now() - startedAt;
  onLog?.({
    level: 'success',
    message: `Local SAST selesai: ${files.length} file kode dipindai (${durationMs} ms, stack: ${validation.detectedStack}).`,
  });

  return {
    ok: true,
    error: null,
    resolvedDir: validation.resolvedDir,
    detectedStack: validation.detectedStack,
    filesScanned: files.length,
    durationMs,
    routes,
    findings: allSastFindings,
  };
}
