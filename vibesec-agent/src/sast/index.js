import { extractOwaspShortCode } from '../owaspRules/findingFactory.js';
import { runSastAstScanner } from './astScanner.js';
import { collectProjectSourceFiles, validateProjectFolder } from './folderValidator.js';
import { extractProjectRoutes } from './routeExtractor.js';
import { runSastSecretScanner } from './secretScanner.js';

/**
 * Orkestrator Local SAST / White-Box Code Analysis (v3.0.0 — Zero-Upload Privacy).
 * Membaca direktori proyek secara lokal, melewati node_modules/vendor/.git,
 * menjalankan AST (DFS) + Regex + Shannon Entropy, dan hanya memotong +-4 baris tersensor.
 */
export async function runLocalSastScan({
  projectDir,
  onFinding,
  onLog,
}) {
  const startedAt = Date.now();
  const validation = await validateProjectFolder(projectDir);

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

  const files = await collectProjectSourceFiles(validation.resolvedDir);
  const routes = extractProjectRoutes(files);

  const allSastFindings = [];
  const handleFinding = (finding) => {
    allSastFindings.push(finding);
    onFinding?.(finding, extractOwaspShortCode(finding.owasp_category));
  };

  runSastSecretScanner(files, { onFinding: handleFinding });
  runSastAstScanner(files, { onFinding: handleFinding });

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
