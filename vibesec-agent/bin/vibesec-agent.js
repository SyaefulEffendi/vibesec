#!/usr/bin/env node
import readline from 'node:readline';
import ora from 'ora';
import { io } from 'socket.io-client';
import { assertLocalhostOrigin } from '../src/guards/originGuard.js';
import { checkLocalTargetReachable } from '../src/utils/portProbe.js';
import {
  logBlacklist,
  logError,
  logPass,
  logPause,
  logPhaseHeader,
  logResume,
  printBanner,
} from '../src/utils/cliLogger.js';
import { launchPlaywrightSession } from '../src/crawler/playwrightRunner.js';
import { attachBackendPortSniffer } from '../src/crawler/backendPortSniffer.js';
import {
  removeLoginPauseBanner,
  showLoginPauseBanner,
} from '../src/crawler/boundingBoxOverlay.js';
import { runBfsPreAuthCrawl } from '../src/crawler/bfsPreAuthCrawler.js';
import { runDomDiffPostAuthCrawl } from '../src/crawler/domDiffPostAuthCrawler.js';

const AGENT_VERSION = '2.1.0';

function parseArgs(argv) {
  const result = {
    token: null,
    server: process.env.VIBESEC_SERVER_URL || 'http://localhost:4000',
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      result.help = true;
    } else if (arg === '--token' || arg === '-t') {
      result.token = argv[i + 1] || null;
      i += 1;
    } else if (arg.startsWith('--token=')) {
      result.token = arg.slice('--token='.length);
    } else if (arg === '--server' || arg === '-s') {
      result.server = argv[i + 1] || result.server;
      i += 1;
    } else if (arg.startsWith('--server=')) {
      result.server = arg.slice('--server='.length);
    }
  }

  return result;
}

function printHelp() {
  printBanner(AGENT_VERSION);
  console.log('Penggunaan:');
  console.log('  vibesec-agent --token <SESSION_TOKEN> [--server http://localhost:4000]\n');
  console.log('Contoh (Monorepo Lokal):');
  console.log('  npm run agent -- --token VS-7741-K9P\n');
  console.log('Contoh (npx):');
  console.log('  npx vibesec-agent --token VS-7741-K9P\n');
}

function waitForInteractiveResume({ page, socket, shouldStop }) {
  return new Promise((resolve) => {
    let settled = false;
    let pollTimer = null;
    let rl = null;

    const finish = (decision) => {
      if (settled) return;
      settled = true;
      if (pollTimer) clearInterval(pollTimer);
      socket.off('agent:resume_post_auth', onSocketResume);
      if (rl) {
        rl.close();
        rl = null;
      }
      resolve(decision);
    };

    const onSocketResume = ({ skipPostAuth = false } = {}) => {
      finish(skipPostAuth ? 'skip' : 'continue');
    };
    socket.on('agent:resume_post_auth', onSocketResume);

    // Polling tombol di dalam banner Chromium
    pollTimer = setInterval(async () => {
      if (shouldStop()) {
        finish('stop');
        return;
      }
      try {
        const decision = await page.evaluate(() => window.__VIBESEC_PAUSE_DECISION__ || null);
        if (decision === 'continue' || decision === 'skip') {
          finish(decision);
        }
      } catch {
        // Halaman mungkin sedang reload saat user submit form login
      }
    }, 350);

    // Trigger alternatif via keyboard terminal CLI (Figma 15: Enter untuk lanjut, 's' untuk lewati)
    if (process.stdin.isTTY) {
      rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      rl.on('line', (line) => {
        const trimmed = line.trim().toLowerCase();
        if (trimmed === 's' || trimmed === 'skip') {
          finish('skip');
        } else {
          finish('continue');
        }
      });
    }
  });
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.token) {
    printHelp();
    process.exit(args.help ? 0 : 1);
  }

  printBanner(AGENT_VERSION);

  let stopRequested = false;
  let pwSession = null;

  const spinner = ora({
    text: `Menghubungkan ke ${args.server} (room ${args.token})...`,
    color: 'green',
  }).start();

  const socket = io(args.server, {
    transports: ['websocket', 'polling'],
    reconnection: true,
    reconnectionAttempts: 5,
    timeout: 10_000,
  });

  const emitLog = (level, message, extra = {}) => {
    socket.emit('agent:log', { level, message, ...extra });
  };

  socket.on('agent:stop_scan', () => {
    stopRequested = true;
  });

  socket.on('scan:cancelled', () => {
    stopRequested = true;
  });

  process.on('SIGINT', async () => {
    stopRequested = true;
    logError('Pemindaian dihentikan oleh pengguna (Ctrl+C).');
    if (pwSession) await pwSession.close();
    socket.disconnect();
    process.exit(0);
  });

  // 1. Handshake ke WebSocket Room
  let handshake;
  try {
    await new Promise((resolve, reject) => {
      socket.once('connect', resolve);
      socket.once('connect_error', reject);
    });

    handshake = await new Promise((resolve) => {
      socket.emit(
        'agent:join',
        { sessionToken: args.token, agentVersion: AGENT_VERSION },
        resolve
      );
    });
  } catch (err) {
    spinner.stop();
    logError(
      `Tidak dapat terhubung ke server VibeSec (${args.server}).`,
      err.message || 'Pastikan vibesec-server sedang berjalan.'
    );
    socket.disconnect();
    process.exit(1);
  }

  spinner.stop();

  if (!handshake?.ok) {
    logError(
      handshake?.message || 'Handshake ditolak oleh server.',
      `Kode: ${handshake?.error || 'REJECTED'}`
    );
    socket.disconnect();
    process.exit(1);
  }

  const { targetUrl, options = {} } = handshake;
  logPass(`Terhubung ke ${args.server}, room ${args.token}`);

  // 2. Origin Guard Strict Localhost Check (FR-CONN-01)
  try {
    assertLocalhostOrigin(targetUrl);
  } catch (guardErr) {
    logError(`${targetUrl} bukan localhost.`, 'Hanya localhost dan 127.0.0.1 yang diizinkan.');
    socket.emit('agent:status', {
      status: 'FAILED',
      errorMessage: guardErr.message,
    });
    socket.disconnect();
    process.exit(1);
  }

  // 3. Target Reachability Check (FR-CONN-02)
  const probe = await checkLocalTargetReachable(targetUrl);
  if (!probe.reachable) {
    logError(
      `${targetUrl} tidak merespons (ECONNREFUSED).`,
      'Jalankan npm run dev (atau server lokal aplikasimu), lalu ulangi perintah.'
    );
    emitLog('error', `Target ${targetUrl} tidak merespons (ECONNREFUSED).`);
    socket.emit('agent:status', {
      status: 'FAILED',
      errorMessage: `Port lokal ${probe.port} tidak aktif listening.`,
    });
    socket.disconnect();
    process.exit(1);
  }

  logPass(`Target ${targetUrl} aktif`, `(${probe.latencyMs} ms)`);
  emitLog('success', `AGENT_READY, ${targetUrl} listening (${probe.latencyMs} ms)`);

  // 4. Launch Playwright Chromium
  try {
    pwSession = await launchPlaywrightSession({
      headed: options.playwrightHeaded !== false,
      onLog: ({ level, message }) => emitLog(level, message),
      onCrash: (crash) => {
        stopRequested = true;
        logError('Server lokal crash saat diuji.', crash.reason);
        emitLog('error', `CRASH_DETECTED: ${crash.reason}`);
        socket.emit('agent:status', {
          status: 'FAILED',
          errorMessage: crash.reason,
        });
      },
    });
  } catch (pwErr) {
    logError('Gagal membuka browser Chromium Playwright.', pwErr.message);
    socket.emit('agent:status', {
      status: 'FAILED',
      errorMessage: `Gagal menjalankan Chromium: ${pwErr.message}`,
    });
    socket.disconnect();
    process.exit(1);
  }

  logPass(
    `Chromium ${pwSession.browserVersion} siap`,
    options.playwrightHeaded !== false ? 'mode headed' : 'mode headless'
  );

  // 5. Attach Backend Port Sniffer
  const sniffer = attachBackendPortSniffer(pwSession.page, targetUrl, {
    onBackendDetected: ({ origin, port }) => {
      logPass(`Backend terdeteksi: ${origin}`);
      emitLog('success', `sniffer: backend ${origin} terdeteksi`);
      socket.emit('agent:status', { backendPort: port });
    },
  });

  // === FASE 1: PRE-AUTH BFS CRAWLING ===
  logPhaseHeader('Fase 1', 'Pre-Auth');
  socket.emit('agent:status', {
    status: 'SCANNING_PRE_AUTH',
    progress: {
      preAuth: { status: 'active', detail: 'Menjelajahi halaman publik BFS d<=2...' },
    },
  });

  const preAuthResult = await runBfsPreAuthCrawl({
    page: pwSession.page,
    targetUrl,
    shouldStop: () => stopRequested || pwSession.crashState.crashed,
    onProgress: ({ currentUrl, currentElement, visitedCount, elementsCount }) => {
      socket.emit('agent:status', {
        progress: {
          preAuth: {
            status: 'active',
            detail: `${visitedCount} halaman, ${elementsCount} elemen, d<=2`,
          },
        },
        telemetry: {
          currentUrl,
          currentElement,
        },
      });
    },
    onLog: ({ level, message }) => emitLog(level, message),
  });

  logPass(
    `BFS d<=2: ${preAuthResult.visitedUrls.length} halaman, ${preAuthResult.totalElementsHighlighted} elemen`,
    `${preAuthResult.durationSec}s`
  );

  if (stopRequested || pwSession.crashState.crashed) {
    await pwSession.close();
    socket.disconnect();
    return;
  }

  // === JEDA INTERAKTIF LOGIN MANUAL (FR-DAST-03) ===
  let postAuthResult = {
    privatePageUrls: [],
    postAuthForms: [],
    domDiffElements: [],
    blacklistSkipped: [],
  };

  if (options.interactiveLogin !== false && !options.skipPostAuth) {
    const pauseStart = Date.now();
    socket.emit('agent:status', {
      status: 'WAITING_USER_LOGIN',
      progress: {
        preAuth: {
          status: 'done',
          detail: `${preAuthResult.visitedUrls.length} halaman, ${preAuthResult.totalElementsHighlighted} elemen, ${preAuthResult.durationSec} dtk`,
        },
        loginPause: {
          status: 'active',
          detail: 'Menunggu login manual oleh pengguna...',
        },
      },
    });
    emitLog('info', '⏸ WAITING_USER_LOGIN — silakan login di Chromium lalu klik Lanjutkan Fase 2');

    await showLoginPauseBanner(pwSession.page);
    // Pastikan banner muncul ulang jika user navigasi halaman saat login
    const onNav = async () => {
      await showLoginPauseBanner(pwSession.page);
    };
    pwSession.page.on('load', onNav);

    logPause(
      'Login di jendela Chromium, lalu klik Lanjutkan Pemeriksaan.',
      'Atau tekan Enter di sini. Ketik s untuk melewati Fase 2.'
    );

    const decision = await waitForInteractiveResume({
      page: pwSession.page,
      socket,
      shouldStop: () => stopRequested || pwSession.crashState.crashed,
    });

    pwSession.page.off('load', onNav);
    await removeLoginPauseBanner(pwSession.page);

    const pauseSec = Math.max(1, Math.round((Date.now() - pauseStart) / 1000));

    if (decision === 'continue' && !stopRequested) {
      const cookies = await pwSession.context.cookies();
      const cookieNames = cookies.map((c) => c.name).join(', ') || 'belum ada cookie';
      logResume(`lanjut (${pauseSec}s), cookie tertangkap: ${cookieNames}`);
      emitLog('success', `▶ resume Fase 2 (${pauseSec}s), cookie: ${cookieNames}`);

      // === FASE 2: POST-AUTH DOM DIFFING & AUTO-HOVER ===
      logPhaseHeader('Fase 2', 'Post-Auth');
      sniffer.setPhase('POST_AUTH');
      socket.emit('agent:status', {
        status: 'SCANNING_POST_AUTH',
        progress: {
          loginPause: { status: 'done', detail: `login manual selesai (${pauseSec} dtk)` },
          postAuth: { status: 'active', detail: 'DOM Diffing & Auto-Hover...', percent: 15 },
        },
      });

      postAuthResult = await runDomDiffPostAuthCrawl({
        page: pwSession.page,
        targetUrl,
        preAuthUrls: preAuthResult.visitedUrls,
        preAuthDomSignatures: preAuthResult.preAuthDomSignatures,
        shouldStop: () => stopRequested || pwSession.crashState.crashed,
        onProgress: ({ percent, currentUrl, currentElement, domDiffCount, blacklistSkipped }) => {
          socket.emit('agent:status', {
            progress: {
              postAuth: {
                status: 'active',
                detail: `ΔT = ${domDiffCount} elemen baru, ${percent}%`,
                percent,
              },
            },
            telemetry: {
              currentUrl,
              currentElement,
              domDiffCount,
              blacklistSkipped,
            },
          });
        },
        onLog: ({ level, message }) => emitLog(level, message),
        onBlacklistSkip: (selectorDesc) => {
          logBlacklist(`Dilewati (blacklist): ${selectorDesc}`);
          emitLog('info', `⊘ blacklist skip ${selectorDesc}`);
        },
      });

      logPass(
        `Post-Auth selesai: ${postAuthResult.privatePageUrls.length} halaman privat, ΔT = +${postAuthResult.domDiffElements.length} elemen baru`
      );
    } else if (decision === 'skip') {
      logPass('Fase 2 dilewati (aplikasi tanpa login).');
      emitLog('info', 'Fase 2 dilewati oleh pengguna (hanya Fase 1 Pre-Auth).');
    }
  }

  // [FASE E HOOK] — 5 Modul Aturan OWASP Top 10 (A01, A02, A03, A05, A07) akan dieksekusi di sini pada Sesi 19-23
  emitLog(
    'success',
    `Crawl Core Fase D selesai (${preAuthResult.visitedUrls.length} halaman publik, ${postAuthResult.privatePageUrls.length} halaman privat, ${sniffer.getDetectedBackends().length} backend API terdeteksi).`
  );
  logPass(
    'Core Crawler Fase D selesai! Modul 5 aturan OWASP Top 10 & laporan Gemini AI akan diaktifkan pada Fase E & F.'
  );

  await pwSession.close();
  socket.disconnect();
}

main().catch((err) => {
  logError('Terjadi error tak terduga pada vibesec-agent.', err.message);
  process.exit(1);
});
