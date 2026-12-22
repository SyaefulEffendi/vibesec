#!/usr/bin/env node
import readline from 'node:readline';
import ora from 'ora';
import { io } from 'socket.io-client';
import { assertLocalhostOrigin } from '../src/guards/originGuard.js';
import { checkLocalTargetReachable } from '../src/utils/portProbe.js';
import {
  logBlacklist,
  logError,
  logInfo,
  logPass,
  logPassRule,
  logPause,
  logPhaseHeader,
  logResume,
  logSummary,
  logWarn,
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
import { runAllOwaspRules } from '../src/owaspRules/index.js';
import { preflightLocalSastFolder, runLocalSastScan } from '../src/sast/index.js';
import { verifyFingerprintMatchesTarget } from '../src/sast/projectMatcher.js';
import { pickNativeProjectFolder } from '../src/utils/nativeFolderPicker.js';

const AGENT_VERSION = '3.0.4';

function parseArgs(argv) {
  const result = {
    token: null,
    server: process.env.VIBESEC_SERVER_URL || 'http://localhost:4000',
    dir: null,
    pickDir: false,
    forceDir: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      result.help = true;
    } else if (arg === '--pick-dir') {
      result.pickDir = true;
    } else if (arg === '--force-dir') {
      result.forceDir = true;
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
    } else if (arg === '--dir' || arg === '-d') {
      result.dir = argv[i + 1] || null;
      i += 1;
    } else if (arg.startsWith('--dir=')) {
      result.dir = arg.slice('--dir='.length);
    }
  }

  return result;
}

function printHelp() {
  printBanner(AGENT_VERSION);
  console.log('Penggunaan:');
  console.log('  vibesec-agent --token <SESSION_TOKEN> [--dir <FOLDER_PROYEK> | --pick-dir] [--force-dir] [--server http://localhost:4000]\n');
  console.log('Contoh Pure DAST (Monorepo Lokal):');
  console.log('  npm run agent -- --token VS-7741-K9P\n');
  console.log('Contoh Hybrid DAST + Local SAST (White-Box):');
  console.log('  npm run agent -- --token VS-7741-K9P --dir ./vulnerable-test-app\n');
  console.log('Contoh (npx):');
  console.log('  npx -y vibesec-agent@latest --token VS-7741-K9P --dir ./my-app --server https://vibesec.tifpsdku.com\n');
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

    // Polling tombol di dalam banner Chromium + pastikan banner muncul ulang setelah navigasi penuh
    pollTimer = setInterval(async () => {
      if (shouldStop()) {
        finish('stop');
        return;
      }
      try {
        const state = await page.evaluate(() => ({
          decision: window.__VIBESEC_PAUSE_DECISION__ || null,
          hasBanner: Boolean(document.getElementById('vibesec-login-pause')),
        }));
        if (state.decision === 'continue' || state.decision === 'skip') {
          finish(state.decision);
        } else if (!state.hasBanner) {
          await showLoginPauseBanner(page);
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
    transports: ['polling', 'websocket'],
    reconnection: true,
    reconnectionAttempts: 5,
    timeout: 15_000,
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

  const scanStartedAt = Date.now();
  const {
    targetUrl,
    options = {},
    localFolderPath = null,
    scanMode: requestedScanMode = 'DAST_ONLY',
    precomputedSastFingerprint = null,
    precomputedSastMeta = null,
  } = handshake;
  let effectiveProjectDir = args.dir || localFolderPath || null;
  const hasBrowserPrecomputedSast = Boolean(precomputedSastMeta && !args.dir && !localFolderPath);
  logPass(`Terhubung ke ${args.server}, room ${args.token}`);
  if (effectiveProjectDir) {
    logPass('Mode Hybrid (DAST + Local SAST) aktif', `folder: ${effectiveProjectDir}`);
  } else if (hasBrowserPrecomputedSast) {
    logPass(
      'Mode Hybrid (DAST + Browser Local SAST) aktif',
      `${precomputedSastMeta.folderName} (${precomputedSastMeta.filesScanned} file · ${precomputedSastMeta.detectedStack})`
    );
  } else if (args.pickDir || requestedScanMode === 'HYBRID_DAST_SAST') {
    logInfo('SAST', 'Mode Hybrid aktif — dialog pemilihan folder OS akan dibuka setelah cek port.');
  }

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

  // 3A. Jika mode Hybrid tanpa --dir & tanpa browser precomputed SAST, buka dialog File Explorer bawaan OS
  if (
    !effectiveProjectDir &&
    !hasBrowserPrecomputedSast &&
    (args.pickDir || requestedScanMode === 'HYBRID_DAST_SAST')
  ) {
    logPause(
      'Membuka jendela File Explorer untuk memilih folder proyek lokal...',
      'Klik masuk ke folder proyekmu lalu tekan tombol Open / Pilih.'
    );
    emitLog('info', '[SAST] Menunggu pengguna memilih folder proyek lokal pada dialog File Explorer...');

    const pickRes = await pickNativeProjectFolder();
    if (!pickRes.ok || pickRes.cancelled || !pickRes.path) {
      const errMsg = pickRes.cancelled
        ? 'Pemilihan folder proyek lokal dibatalkan oleh pengguna.'
        : pickRes.error || 'Gagal memilih folder proyek lokal.';
      logError(errMsg, 'Kuota harian tidak terpotong. Jalankan ulang atau isi --dir "<path>".');
      emitLog('error', `[SAST] ${errMsg}`);
      socket.emit('agent:status', {
        status: 'FAILED',
        errorMessage: errMsg,
      });
      await new Promise((r) => setTimeout(r, 400));
      socket.disconnect();
      process.exit(1);
    }

    effectiveProjectDir = pickRes.path;
    logPass('Folder proyek dipilih dari File Explorer', effectiveProjectDir);
    emitLog('success', `[SAST] Folder dipilih: ${effectiveProjectDir}`);
    socket.emit('agent:status', { localFolderPath: effectiveProjectDir });
  }

  // 3B. Pra-validasi Folder Local SAST & Kecocokan Proyek vs Target Localhost (Fail-Fast)
  let sastPreflight = null;
  if (hasBrowserPrecomputedSast && precomputedSastFingerprint && !args.forceDir) {
    const matchRes = await verifyFingerprintMatchesTarget({
      targetUrl,
      fingerprint: precomputedSastFingerprint,
    });
    if (!matchRes.matched) {
      logError(
        matchRes.reason,
        'Pilih kembali folder proyek yang sesuai di halaman Audit Baru, atau tambahkan --force-dir jika memang sengaja beda folder.'
      );
      emitLog('error', `[SAST_GUARD] ${matchRes.reason}`);
      socket.emit('agent:status', {
        status: 'FAILED',
        errorMessage: matchRes.reason,
      });
      await new Promise((r) => setTimeout(r, 400));
      socket.disconnect();
      process.exit(1);
    }
    logPass(
      `Folder SAST dari browser ("${precomputedSastMeta.folderName}") cocok dengan ${targetUrl}`,
      `${precomputedSastMeta.detectedStack} (${precomputedSastMeta.filesScanned} file)`
    );
    emitLog(
      'success',
      `[SAST_GUARD] Folder SAST dari browser cocok dengan target (${precomputedSastMeta.detectedStack})`
    );
  } else if (effectiveProjectDir) {
    sastPreflight = await preflightLocalSastFolder({
      projectDir: effectiveProjectDir,
      targetUrl,
      forceDir: args.forceDir,
    });

    if (!sastPreflight.ok) {
      logError(
        sastPreflight.error,
        sastPreflight.code === 'PROJECT_TARGET_MISMATCH'
          ? 'Perbaiki path --dir agar sesuai aplikasi yang berjalan di localhost, atau tambahkan --force-dir jika memang sengaja beda folder.'
          : 'Pastikan path --dir mengarah ke folder root proyek web yang valid.'
      );
      emitLog('error', `[SAST_GUARD] ${sastPreflight.error}`);
      socket.emit('agent:status', {
        status: 'FAILED',
        errorMessage: sastPreflight.error,
      });
      await new Promise((r) => setTimeout(r, 400));
      socket.disconnect();
      process.exit(1);
    }

    logPass(
      `Folder SAST terverifikasi cocok dengan ${targetUrl}`,
      `${sastPreflight.validation.detectedStack} (${sastPreflight.files.length} file)`
    );
    emitLog(
      'success',
      `[SAST_GUARD] Folder cocok dengan target (${sastPreflight.validation.detectedStack}, ${sastPreflight.files.length} file)`
    );
  }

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

  // === FASE 3: EKSEKUSI 5 MODUL ATURAN OWASP TOP 10 (A01, A02, A03, A05, A07) ===
  if (stopRequested || pwSession.crashState.crashed) {
    await pwSession.close();
    socket.disconnect();
    return;
  }

  logPhaseHeader('Fase 3', 'Audit 5 Kategori OWASP Top 10 (A01, A02, A03, A05, A07)');
  socket.emit('agent:status', {
    status: 'SCANNING_POST_AUTH',
    progress: {
      postAuth: {
        status: 'active',
        detail: 'Menjalankan 5 modul aturan OWASP Top 10...',
        percent: 45,
      },
    },
  });

  const findings = await runAllOwaspRules({
    pwSession,
    page: pwSession.page,
    targetUrl,
    preAuthResult,
    postAuthResult,
    sniffer,
    shouldStop: () => stopRequested || pwSession.crashState.crashed,
    onFinding: (finding, owaspCode) => {
      if (finding.status_badge === 'PERINGATAN') {
        logWarn(owaspCode, `${finding.check_title}`);
        emitLog('warn', finding.check_title, { owasp: owaspCode, badge: 'PERINGATAN' });
      } else if (finding.status_badge === 'INFO') {
        logInfo(owaspCode, `${finding.check_title}`);
        emitLog('info', finding.check_title, { owasp: owaspCode, badge: 'INFO' });
      } else {
        logPassRule(owaspCode, `${finding.check_title}`);
        emitLog('success', finding.check_title, { owasp: owaspCode, badge: 'LULUS' });
      }
    },
    onProgress: ({ percent, detail, currentUrl, currentElement, activePayload }) => {
      socket.emit('agent:status', {
        ...(percent !== undefined
          ? {
              progress: {
                postAuth: {
                  status: percent >= 100 ? 'done' : 'active',
                  detail: detail || 'Audit OWASP Top 10...',
                  percent,
                },
              },
            }
          : {}),
        telemetry: {
          ...(currentUrl ? { currentUrl } : {}),
          ...(currentElement ? { currentElement } : {}),
          ...(activePayload ? { activePayload } : {}),
        },
      });
    },
    onLog: ({ level, message, owasp }) => emitLog(level, message, { owasp }),
  });

  if (stopRequested || pwSession.crashState.crashed) {
    await pwSession.close();
    socket.disconnect();
    return;
  }

  // === FASE 3B: LOCAL SAST / WHITE-BOX CODE ANALYSIS (OPSIONAL — HYBRID MODE) ===
  let sastResult = null;
  if (effectiveProjectDir) {
    logPhaseHeader('Fase 3B', 'Local SAST (AST + Regex + Shannon Entropy — Zero-Upload)');
    socket.emit('agent:status', {
      status: 'SCANNING_SAST',
      progress: {
        postAuth: {
          status: 'done',
          detail: `${findings.length} pemeriksaan DAST OWASP selesai`,
          percent: 100,
        },
        sast: {
          status: 'active',
          detail: 'Memindai kode lokal (AST + Shannon Entropy)...',
        },
      },
    });

    sastResult = await runLocalSastScan({
      projectDir: effectiveProjectDir,
      preloadedValidation: sastPreflight?.validation || null,
      preloadedFiles: sastPreflight?.files || null,
      onFinding: (finding, owaspCode) => {
        const locationLabel = finding.file_path
          ? ` [${finding.file_path}${finding.line_number ? `:${finding.line_number}` : ''}]`
          : '';
        if (finding.status_badge === 'PERINGATAN') {
          logWarn(`SAST/${owaspCode}`, `${finding.check_title}${locationLabel}`);
          emitLog('warn', `[SAST] ${finding.check_title}${locationLabel}`, {
            owasp: owaspCode,
            badge: 'PERINGATAN',
            source: 'SAST',
          });
        } else if (finding.status_badge === 'INFO') {
          logInfo(`SAST/${owaspCode}`, `${finding.check_title}${locationLabel}`);
          emitLog('info', `[SAST] ${finding.check_title}${locationLabel}`, {
            owasp: owaspCode,
            badge: 'INFO',
            source: 'SAST',
          });
        } else {
          logPassRule(`SAST/${owaspCode}`, `${finding.check_title}`);
          emitLog('success', `[SAST] ${finding.check_title}`, {
            owasp: owaspCode,
            badge: 'LULUS',
            source: 'SAST',
          });
        }
      },
      onLog: ({ level, message }) => emitLog(level, message, { source: 'SAST' }),
    });

    if (sastResult.ok) {
      findings.push(...sastResult.findings);
      logPass(
        `Local SAST selesai: ${sastResult.filesScanned} file kode dipindai (${sastResult.findings.length} cek SAST)`,
        `${sastResult.durationMs} ms · ${sastResult.detectedStack}`
      );
      socket.emit('agent:status', {
        detectedStack: sastResult.detectedStack,
        sastFilesScanned: sastResult.filesScanned,
        progress: {
          sast: {
            status: 'done',
            detail: `${sastResult.filesScanned} file dipindai (${sastResult.durationMs} ms · ${sastResult.detectedStack})`,
          },
        },
      });
    } else {
      logInfo('SAST', `Local SAST dilewati: ${sastResult.error}`);
      socket.emit('agent:status', {
        progress: {
          sast: {
            status: 'done',
            detail: `Dilewati: ${sastResult.error}`,
          },
        },
      });
    }
  }

  if (stopRequested || pwSession.crashState.crashed) {
    await pwSession.close();
    socket.disconnect();
    return;
  }

  // === FASE 4: PENGIRIMAN HASIL TERSTRUKTUR KE SERVER & PENYUSUNAN LAPORAN ===
  if (hasBrowserPrecomputedSast && !sastResult) {
    socket.emit('agent:status', {
      status: 'SCANNING_SAST',
      detectedStack: precomputedSastMeta.detectedStack,
      sastFilesScanned: precomputedSastMeta.filesScanned,
      progress: {
        sast: {
          status: 'done',
          detail: `${precomputedSastMeta.filesScanned} file dipindai lokal di browser (${precomputedSastMeta.detectedStack})`,
        },
      },
    });
  }
  const finalScanMode =
    sastResult?.ok || hasBrowserPrecomputedSast ? 'HYBRID_DAST_SAST' : 'DAST_ONLY';
  logPhaseHeader('Fase 4', 'Penyusunan Laporan & Skor Keamanan');
  socket.emit('agent:status', {
    status: 'GENERATING_REPORT',
    progress: {
      postAuth: {
        status: 'done',
        detail: `${findings.length} pemeriksaan OWASP selesai`,
        percent: 100,
      },
      ...(sastResult?.ok
        ? {
            sast: {
              status: 'done',
              detail: `${sastResult.filesScanned} file dipindai (${sastResult.detectedStack})`,
            },
          }
        : {}),
      remediation: {
        status: 'active',
        detail: 'Menghitung skor keamanan & menyusun remediasi...',
      },
    },
  });

  const durationSeconds = Math.max(1, Math.round((Date.now() - scanStartedAt) / 1000));
  const submitSpinner = ora({
    text: `Mengirim ${findings.length} temuan terstruktur ke vibesec-server...`,
    color: 'green',
  }).start();

  const submitAck = await new Promise((resolve) => {
    socket.timeout(60_000).emit(
      'agent:submit_findings',
      {
        findings,
        durationSeconds,
        scanMode: finalScanMode,
        sastFilesScanned: sastResult?.filesScanned ?? 0,
        detectedStack: sastResult?.detectedStack ?? null,
        metadata: {
          preAuthPages: preAuthResult.visitedUrls.length,
          postAuthPages: postAuthResult.privatePageUrls.length,
          domDiffCount: postAuthResult.domDiffElements.length,
          blacklistSkipped: postAuthResult.blacklistSkipped.length,
          detectedBackends: sniffer.getDetectedBackends(),
          sastFilesScanned: sastResult?.filesScanned ?? 0,
          sastDetectedStack: sastResult?.detectedStack ?? null,
          sastRoutesFound:
            (sastResult?.routes?.pageRoutes?.length ?? 0) +
            (sastResult?.routes?.apiRoutes?.length ?? 0),
        },
      },
      (err, response) => {
        if (err) resolve({ ok: false, message: 'Timeout mengirim laporan ke server.' });
        else resolve(response);
      }
    );
  });

  submitSpinner.stop();

  if (submitAck?.ok) {
    logSummary({
      warning: submitAck.counts?.warning ?? 0,
      info: submitAck.counts?.info ?? 0,
      pass: submitAck.counts?.pass ?? 0,
      score: submitAck.score ?? 0,
      grade: submitAck.grade ?? 'F',
      reportUrl: submitAck.reportUrl || `${args.server.replace(':4000', ':5173')}/scans/${handshake.sessionId}/report`,
    });
  } else {
    logError(
      'Gagal menyimpan laporan pemindaian di server.',
      submitAck?.message || 'Cek koneksi vibesec-server.'
    );
  }

  await pwSession.close();
  socket.disconnect();
}

main().catch((err) => {
  logError('Terjadi error tak terduga pada vibesec-agent.', err.message);
  process.exit(1);
});
