/**
 * Route Extractor (FR-SAST-02):
 * Membaca definisi route halaman & API dari kode sumber React, Express, atau Laravel/PHP
 * untuk melengkapi pemetaan cakupan aplikasi pada mode Hybrid DAST + SAST.
 */
export function extractProjectRoutes(files = []) {
  const pageRoutes = new Set();
  const apiRoutes = new Set();

  const reactRouteRegex = /<Route[^>]+path\s*=\s*['"`]([^'"`]+)['"`]/g;
  const spaPathCompareRegex = /path\s*===\s*['"`](\/[a-zA-Z0-9/_-]*)['"`]/g;
  const expressRouteRegex =
    /\b(?:app|router)\.(get|post|put|patch|delete)\s*\(\s*['"`](\/[^'"`]+)['"`]/gi;
  const laravelRouteRegex =
    /Route::(get|post|put|patch|delete)\s*\(\s*['"`](\/[^'"`]*)['"`]/gi;

  for (const file of files) {
    if (file.isEnvFile) continue;
    const content = file.content || '';

    let m;
    reactRouteRegex.lastIndex = 0;
    while ((m = reactRouteRegex.exec(content)) !== null) {
      if (m[1] && m[1].startsWith('/') && !m[1].includes('*') && !m[1].includes(':')) {
        pageRoutes.add(m[1]);
      }
    }

    spaPathCompareRegex.lastIndex = 0;
    while ((m = spaPathCompareRegex.exec(content)) !== null) {
      if (m[1] && m[1].startsWith('/')) {
        pageRoutes.add(m[1]);
      }
    }

    expressRouteRegex.lastIndex = 0;
    while ((m = expressRouteRegex.exec(content)) !== null) {
      apiRoutes.add(`${m[1].toUpperCase()} ${m[2]}`);
    }

    laravelRouteRegex.lastIndex = 0;
    while ((m = laravelRouteRegex.exec(content)) !== null) {
      const routePath = m[2].startsWith('/') ? m[2] : `/${m[2]}`;
      if (file.relPath.includes('api.php')) {
        apiRoutes.add(`${m[1].toUpperCase()} /api${routePath}`);
      } else {
        pageRoutes.add(routePath);
      }
    }
  }

  return {
    pageRoutes: Array.from(pageRoutes).slice(0, 30),
    apiRoutes: Array.from(apiRoutes).slice(0, 40),
  };
}
