import { chromium } from 'playwright';
import { isLocalhostUrl } from '../guards/originGuard.js';

const CONSECUTIVE_500_THRESHOLD = 3;

/**
 * Pengelola browser Chromium lokal via Playwright (FR-DAST-01 & FR-DAST-06):
 * - Origin Redirect Lock: memblokir navigasi keluar ke domain internet publik
 * - Crash Detector: menghentikan scan secara aman jika server lokal mengembalikan
 *   500 Internal Server Error 3× berturut-turut atau menolak koneksi (ECONNREFUSED)
 */
async function launchChromiumWithFallback(headed) {
  const baseOpts = {
    headless: !headed,
    args: ['--no-first-run', '--no-default-browser-check'],
  };

  try {
    return await chromium.launch(baseOpts);
  } catch (primaryErr) {
    const missingBin = /Executable doesn't exist|Failed to launch/i.test(primaryErr.message || '');
    if (!missingBin) throw primaryErr;

    // Fallback ke browser Chrome / Edge sistem agar npx vibesec-agent langsung jalan tanpa unduh 150MB
    for (const channel of ['chrome', 'msedge']) {
      try {
        return await chromium.launch({ ...baseOpts, channel });
      } catch {
        // lanjut coba channel berikutnya
      }
    }

    throw new Error(
      'Browser Chromium belum terpasang. Jalankan "npx playwright install chromium" atau pastikan Google Chrome/Microsoft Edge terpasang.'
    );
  }
}

export async function launchPlaywrightSession({ headed = true, onLog, onCrash }) {
  const browser = await launchChromiumWithFallback(headed);

  const browserVersion = browser.version();
  const context = await browser.newContext({
    viewport: { width: 1280, height: 800 },
    ignoreHTTPSErrors: true,
  });

  const page = await context.newPage();

  const crashState = {
    crashed: false,
    consecutive500: 0,
    lastErrorUrl: null,
    reason: null,
  };

  // Origin Redirect Lock (FR-DAST-06 #1)
  await context.route('**/*', async (route) => {
    const req = route.request();
    const url = req.url();

    // Izinkan data:, blob:, about:blank internal browser
    if (url.startsWith('data:') || url.startsWith('blob:') || url.startsWith('about:')) {
      await route.continue();
      return;
    }

    if (!isLocalhostUrl(url)) {
      if (req.isNavigationRequest()) {
        onLog?.({
          level: 'warn',
          message: `Origin Guard memblokir redirect ke domain luar: ${url}`,
        });
      }
      await route.abort('blockedbyclient');
      return;
    }

    await route.continue();
  });

  // Crash Detector (FR-DAST-06 #2)
  page.on('response', (res) => {
    const url = res.url();
    if (!isLocalhostUrl(url)) return;

    if (res.status() >= 500) {
      // Catat berturut-turut hanya untuk error non-SQLi-simulasi atau hitung total beruntun
      crashState.consecutive500 += 1;
      crashState.lastErrorUrl = url;
      if (crashState.consecutive500 >= CONSECUTIVE_500_THRESHOLD && !crashState.crashed) {
        crashState.crashed = true;
        crashState.reason = `Server lokal mengembalikan HTTP 500 sebanyak ${crashState.consecutive500} kali berturut-turut di ${url}.`;
        onCrash?.(crashState);
      }
    } else if (res.status() < 500) {
      crashState.consecutive500 = 0;
    }
  });

  page.on('requestfailed', (req) => {
    const errText = req.failure()?.errorText || '';
    const url = req.url();
    if (
      isLocalhostUrl(url) &&
      req.isNavigationRequest() &&
      /ERR_CONNECTION_REFUSED|ERR_EMPTY_RESPONSE/i.test(errText) &&
      !crashState.crashed
    ) {
      crashState.crashed = true;
      crashState.lastErrorUrl = url;
      crashState.reason = `Server lokal berhenti merespons (${errText}) di ${url}.`;
      onCrash?.(crashState);
    }
  });

  return {
    browser,
    browserVersion,
    context,
    page,
    crashState,
    resetCrashCounter() {
      crashState.consecutive500 = 0;
    },
    async createIncognitoContext() {
      return browser.newContext({
        viewport: { width: 1280, height: 800 },
        ignoreHTTPSErrors: true,
      });
    },
    async close() {
      await context.close().catch(() => {});
      await browser.close().catch(() => {});
    },
  };
}
