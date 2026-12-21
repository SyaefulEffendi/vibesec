import { useEffect, useRef } from 'react';
import {
  Ban,
  Check,
  Globe,
  Pause,
  Radio,
  Shield,
  Terminal,
  X,
} from 'lucide-react';
import { Button } from '../ui/Button';

const STATUS_HEADLINES = {
  SCANNING_PRE_AUTH: 'Robot sedang memeriksa halaman publik aplikasimu',
  WAITING_USER_LOGIN: 'Jeda interaktif — silakan login ke aplikasimu di jendela Chromium',
  SCANNING_POST_AUTH: 'Robot sedang menguji halaman internal & aturan OWASP Top 10',
  SCANNING_SAST: 'Local Agent sedang menganalisis kode lokal (AST + Entropy — Zero-Upload)',
  GENERATING_REPORT: 'Menghitung skor keamanan & menyusun remediasi AI',
};

function getPhaseState(currentStatus, phaseKey, isHybrid = false) {
  const order = isHybrid
    ? {
        SCANNING_PRE_AUTH: 1,
        WAITING_USER_LOGIN: 2,
        SCANNING_POST_AUTH: 3,
        SCANNING_SAST: 4,
        GENERATING_REPORT: 5,
        COMPLETED: 6,
      }
    : {
        SCANNING_PRE_AUTH: 1,
        WAITING_USER_LOGIN: 2,
        SCANNING_POST_AUTH: 3,
        SCANNING_SAST: 3,
        GENERATING_REPORT: 4,
        COMPLETED: 5,
      };
  const stepNum = isHybrid
    ? { preAuth: 1, loginPause: 2, postAuth: 3, sast: 4, remediation: 5 }[phaseKey] || 1
    : { preAuth: 1, loginPause: 2, postAuth: 3, remediation: 4 }[phaseKey] || 1;
  const currentNum = order[currentStatus] || 1;
  if (currentNum > stepNum) return 'done';
  if (currentNum === stepNum) return 'active';
  return 'pending';
}

function logColorClass(entry) {
  if (entry.badge === 'PERINGATAN' || entry.level === 'error') return 'text-[#FE6B6B]';
  if (entry.badge === 'LULUS' || entry.level === 'success') return 'text-[#B9FF66]';
  if (entry.level === 'warn') return 'text-[#FDE047]';
  return 'text-[#D9DAE0]';
}

/**
 * Live Scan Monitor persis Figma Frame 04 + State 4 Disconnect Figma Frame 13.
 */
export function LiveScanMonitor({
  session,
  project,
  liveState,
  agentDisconnected,
  onResumePostAuth,
  onStopScan,
  stopping = false,
}) {
  const logEndRef = useRef(null);

  const status = liveState?.status || session?.status || 'SCANNING_PRE_AUTH';
  const counts = liveState?.counts || {
    warning: session?.warningCount || 0,
    info: session?.infoCount || 0,
    pass: session?.passCount || 0,
  };
  const backendPort = liveState?.backendPort || project?.backendPort || null;
  const progress = liveState?.progress || {};
  const telemetry = liveState?.telemetry || {};
  const logs = liveState?.logs || [];

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs.length]);

  const isHybrid =
    liveState?.scanMode === 'HYBRID_DAST_SAST' ||
    session?.scanMode === 'HYBRID_DAST_SAST' ||
    status === 'SCANNING_SAST';

  const phases = [
    {
      key: 'preAuth',
      num: '1',
      title: 'Pemindaian Halaman Publik',
      detail: progress.preAuth?.detail || 'Menjelajahi halaman publik d≤2',
    },
    {
      key: 'loginPause',
      num: '2',
      title: 'Jeda Interaktif Login',
      detail: progress.loginPause?.detail || 'Login manual oleh pengguna',
    },
    {
      key: 'postAuth',
      num: '3',
      title: 'Halaman Privat & Audit OWASP',
      detail:
        progress.postAuth?.detail ||
        (telemetry.domDiffCount
          ? `ΔT = ${telemetry.domDiffCount} elemen baru`
          : 'Menunggu sesi login'),
      percent: progress.postAuth?.percent ?? 0,
    },
    ...(isHybrid
      ? [
          {
            key: 'sast',
            num: '4',
            title: 'Local SAST (AST + Entropy)',
            detail: progress.sast?.detail || 'Analisis kode lokal tanpa upload file',
          },
        ]
      : []),
    {
      key: 'remediation',
      num: isHybrid ? '5' : '4',
      title: 'VibeSec Agent Remediation',
      detail: progress.remediation?.detail || 'Menunggu hasil pemindaian agent',
    },
  ];

  return (
    <div className="grid min-h-screen bg-[#F6F6F8] text-[#191A23] lg:grid-cols-[364px_1fr]">
      {/* Left Dark Telemetry Sidebar (Figma 04) */}
      <aside className="surface-dark flex flex-col justify-between gap-5 bg-[#191A23] p-5 text-white lg:h-screen lg:sticky lg:top-0">
        <div className="space-y-5">
          {/* Header */}
          <div className="flex items-center gap-3">
            <img
              src="/brand/logo-emblem.png"
              alt="VibeSec"
              className="h-10 w-10 rounded-[10px] border border-[#B9FF66] object-contain"
            />
            <div className="min-w-0 leading-tight">
              <h1 className="text-[16px] font-bold text-white">Live Scan Monitor</h1>
              <p className="truncate font-mono text-[11px] text-[#9A9CA8]">
                {project?.projectName}, {project?.targetUrl}
              </p>
            </div>
          </div>

          {/* Room & Status strip */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="rounded-[6px] bg-[#B9FF66] px-2.5 py-1 font-mono text-[11px] font-bold text-[#191A23]">
              WS ROOM {session?.sessionToken}
            </span>
            <span className="inline-flex items-center gap-1.5 font-mono text-[10.5px] font-semibold text-[#B9FF66]">
              <span
                className={`h-2 w-2 rounded-full ${
                  agentDisconnected ? 'bg-[#FE6B6B]' : 'bg-[#B9FF66] animate-pulse'
                }`}
              />
              <span>{agentDisconnected ? 'RECONNECTING' : status}</span>
            </span>
          </div>

          {/* 4-Phase Stepper */}
          <div className="space-y-3">
            <p className="text-[11px] font-medium text-[#9A9CA8]">Tahapan pemindaian</p>
            <ol className="space-y-3">
              {phases.map((p) => {
                const st = getPhaseState(status, p.key, isHybrid);
                return (
                  <li key={p.key} className="flex items-start gap-3">
                    <span
                      className={`mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full font-mono text-[11px] font-bold ${
                        st === 'done'
                          ? 'border border-[#B9FF66] bg-[#191A23] text-[#B9FF66]'
                          : st === 'active'
                            ? 'bg-[#B9FF66] text-[#191A23]'
                            : 'border border-[#3D4050] bg-[#22232E] text-[#9A9CA8]'
                      }`}
                    >
                      {st === 'done' ? <Check className="h-3.5 w-3.5 stroke-[3]" /> : p.num}
                    </span>

                    <div className="min-w-0 flex-1 space-y-1">
                      <p
                        className={`text-[13px] font-semibold leading-tight ${
                          st === 'active'
                            ? 'text-[#B9FF66]'
                            : st === 'done'
                              ? 'text-white'
                              : 'text-[#9A9CA8]'
                        }`}
                      >
                        {p.title}
                      </p>
                      <p className="font-mono text-[10.5px] text-[#9A9CA8]">{p.detail}</p>

                      {p.key === 'postAuth' && st === 'active' && (
                        <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#2A2B36]">
                          <div
                            className="h-full rounded-full bg-[#B9FF66] transition-all duration-300"
                            style={{ width: `${Math.max(12, Math.min(100, p.percent || 35))}%` }}
                          />
                        </div>
                      )}
                    </div>
                  </li>
                );
              })}
            </ol>
          </div>

          {/* 4 Metric Counter Tiles (Figma 04) */}
          <div className="grid grid-cols-4 gap-2">
            <div className="rounded-[10px] bg-[#22232E] p-2.5 text-center">
              <p className="font-mono text-[18px] font-bold leading-none text-[#FE6B6B]">
                {counts.warning}
              </p>
              <p className="mt-1 font-mono text-[8.5px] text-[#9A9CA8]">PERINGATAN</p>
            </div>
            <div className="rounded-[10px] bg-[#22232E] p-2.5 text-center">
              <p className="font-mono text-[18px] font-bold leading-none text-white">
                {counts.info}
              </p>
              <p className="mt-1 font-mono text-[8.5px] text-[#9A9CA8]">INFO</p>
            </div>
            <div className="rounded-[10px] bg-[#22232E] p-2.5 text-center">
              <p className="font-mono text-[18px] font-bold leading-none text-[#B9FF66]">
                {counts.pass}
              </p>
              <p className="mt-1 font-mono text-[8.5px] text-[#9A9CA8]">LULUS</p>
            </div>
            <div className="rounded-[10px] bg-[#22232E] p-2.5 text-center">
              <p className="font-mono text-[14px] font-bold leading-[18px] text-[#B9FF66]">
                {backendPort ? `:${backendPort}` : '–'}
              </p>
              <p className="mt-1 font-mono text-[8.5px] text-[#9A9CA8]">BACKEND</p>
            </div>
          </div>
        </div>

        {/* Live WebSocket Log Console */}
        <div className="flex min-h-[220px] flex-1 flex-col overflow-hidden rounded-[14px] border border-[#2C2E3C] bg-[#12131A]">
          <div className="flex items-center justify-between border-b border-[#262835] px-3.5 py-2">
            <span className="flex items-center gap-1.5 font-mono text-[10.5px] text-[#9A9CA8]">
              <Terminal className="h-3 w-3 text-[#B9FF66]" aria-hidden="true" />
              <span>Log WebSocket (socket.io)</span>
            </span>
            <span className="font-mono text-[10px] text-[#5C5E6B]">{logs.length} baris</span>
          </div>

          <div
            className="flex-1 space-y-1.5 overflow-y-auto p-3 font-mono text-[10.5px] leading-relaxed"
            role="log"
            aria-live="polite"
          >
            {logs.length === 0 ? (
              <p className="text-[#5C5E6B]">Menunggu aliran log dari local agent...</p>
            ) : (
              logs.map((entry) => (
                <div key={entry.id} className="flex gap-2">
                  <span className="shrink-0 text-[#5C5E6B]">{entry.time}</span>
                  <span className={`break-words ${logColorClass(entry)}`}>{entry.message}</span>
                </div>
              ))
            )}
            <div ref={logEndRef} />
          </div>
        </div>
      </aside>

      {/* Right Main Viewport (Figma 04) */}
      <main className="flex flex-col justify-between p-5 sm:p-8">
        <div className="space-y-5">
          {/* Top Bar */}
          <header className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <p className="text-[12px] font-medium text-[#5C5E6B]">
                Jendela Chromium (Playwright, headed)
              </p>
              <h2 className="text-[18px] font-bold text-[#191A23] sm:text-[20px]">
                {STATUS_HEADLINES[status] || 'Pemindaian DAST sedang berlangsung'}
              </h2>
            </div>

            <div className="flex items-center gap-2.5">
              <Button
                type="button"
                variant="primary"
                size="sm"
                disabled={stopping}
                onClick={() => onStopScan?.(true)}
              >
                <Ban className="h-3.5 w-3.5 text-[#FE6B6B]" aria-hidden="true" />
                <span>{stopping ? 'Menghentikan...' : 'Hentikan aman'}</span>
              </Button>
            </div>
          </header>

          {/* Figma 13 State 4 — Koneksi Agent Terputus */}
          {agentDisconnected && (
            <div
              role="alert"
              className="space-y-4 rounded-[18px] border-2 border-[#191A23] bg-white p-5 shadow-[6px_6px_0px_0px_#191A23]"
            >
              <div className="flex items-start gap-3 rounded-[12px] bg-[#191A23] px-4 py-3.5 text-white">
                <Radio className="mt-0.5 h-5 w-5 shrink-0 text-[#FE6B6B] animate-pulse" aria-hidden="true" />
                <div>
                  <p className="text-[14px] font-bold">Menyambung ulang ke agent...</p>
                  <p className="mt-0.5 text-[12px] text-[#9A9CA8]">
                    Terputus pada tahap {status}. Hasil sementara tetap tersimpan di room{' '}
                    {session?.sessionToken}.
                  </p>
                </div>
              </div>
              <p className="text-[13px] leading-relaxed text-[#5C5E6B]">
                Pastikan terminal yang menjalankan <code className="font-mono text-[#191A23]">vibesec-agent</code>{' '}
                masih terbuka dan laptop tidak masuk mode sleep. Kalau agent kembali dalam 2 menit,
                scan dilanjutkan otomatis.
              </p>
              <div className="flex flex-wrap gap-3">
                <Button type="button" variant="primary" size="sm" onClick={() => onStopScan?.(true)}>
                  <X className="h-3.5 w-3.5 text-[#B9FF66]" aria-hidden="true" />
                  <span>Hentikan dan simpan hasil</span>
                </Button>
              </div>
            </div>
          )}

          {/* Simulated Live Chromium Telemetry Card (Figma 04) */}
          <div className="overflow-hidden rounded-[20px] border-2 border-[#191A23] bg-white shadow-[8px_8px_0px_0px_#191A23]">
            {/* Browser chrome bar */}
            <div className="flex flex-wrap items-center gap-3 border-b border-[#D9DAE0] bg-[#F6F6F8] px-4 py-3">
              <img src="/landing/window-dots.svg" alt="" className="h-3 w-[48px] shrink-0" />
              <div className="flex items-center gap-2 rounded-[8px] border border-[#D9DAE0] bg-white px-2.5 py-1 text-[12px] font-medium">
                <img src="/brand/logo-emblem.png" alt="" className="h-4 w-4 object-contain" />
                <span className="truncate max-w-[160px]">{project?.projectName}</span>
              </div>
              <div className="flex min-w-0 flex-1 items-center gap-2 rounded-[8px] border-[1.5px] border-[#191A23] bg-white px-3 py-1.5">
                <Globe className="h-3.5 w-3.5 shrink-0 text-[#5C5E6B]" aria-hidden="true" />
                <span className="truncate font-mono text-[12px] font-medium text-[#191A23]">
                  {telemetry.currentUrl || project?.targetUrl}
                </span>
              </div>
            </div>

            {/* Interactive Login Pause Banner (Figma 04) */}
            <div
              className={`flex flex-wrap items-center justify-between gap-3 border-b-2 border-[#191A23] px-5 py-3.5 ${
                status === 'WAITING_USER_LOGIN' ? 'bg-[#B9FF66]' : 'bg-[#B9FF66]/45'
              }`}
            >
              <div className="flex items-center gap-2.5 text-[12.5px] font-semibold text-[#191A23]">
                <Pause className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>
                  {status === 'WAITING_USER_LOGIN'
                    ? 'Jeda Interaktif: Silakan Login ke aplikasi Anda di Chromium, lalu klik [Lanjutkan Pemeriksaan]'
                    : 'Jeda Interaktif Login akan otomatis aktif begitu pemeriksaan halaman publik selesai.'}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={status !== 'WAITING_USER_LOGIN'}
                  onClick={() => onResumePostAuth?.(false)}
                  className="inline-flex items-center gap-1.5 rounded-[10px] bg-[#191A23] px-3.5 py-2 text-[12px] font-semibold text-[#B9FF66] disabled:opacity-45 cursor-pointer disabled:cursor-not-allowed"
                >
                  <span>Lanjutkan Pemeriksaan</span>
                  <span aria-hidden="true">↗</span>
                </button>
                <button
                  type="button"
                  disabled={status !== 'WAITING_USER_LOGIN'}
                  onClick={() => onResumePostAuth?.(true)}
                  className="inline-flex items-center gap-1.5 rounded-[10px] border-[1.5px] border-[#191A23] bg-[#B9FF66] px-3 py-2 text-[12px] font-semibold text-[#191A23] disabled:opacity-45 cursor-pointer disabled:cursor-not-allowed"
                >
                  <span>Lewati — Tanpa Login</span>
                </button>
              </div>
            </div>

            {/* Live DOM Probe Telemetry Body */}
            <div className="space-y-5 p-6 sm:p-8">
              <div className="grid gap-4 md:grid-cols-2">
                <div className="rounded-[14px] border-2 border-[#191A23] bg-[#F6F6F8] p-4">
                  <p className="font-mono text-[10.5px] font-bold uppercase text-[#5C5E6B]">
                    Elemen DOM Sedang Disorot (#vibesec-overlay)
                  </p>
                  <p className="mt-2 font-mono text-[14px] font-bold text-[#191A23]">
                    {telemetry.currentElement || 'Menunggu target DOM dari Playwright...'}
                  </p>
                  <p className="mt-1 text-[12px] text-[#5C5E6B]">
                    Kotak lime bergerak langsung di jendela Chromium lokal laptopmu.
                  </p>
                </div>

                <div className="rounded-[14px] border-2 border-[#191A23] bg-white p-4">
                  <p className="font-mono text-[10.5px] font-bold uppercase text-[#5C5E6B]">
                    Payload Uji Aktif (Safe Probe)
                  </p>
                  <p className="mt-2 truncate rounded-[8px] border border-[#FE6B6B] bg-[#FFF5F5] px-3 py-2 font-mono text-[12.5px] text-[#191A23]">
                    {telemetry.activePayload || 'Belum ada injeksi aktif saat ini'}
                  </p>
                  <p className="mt-1 text-[12px] text-[#5C5E6B]">
                    ΔT DOM Diffing: <strong>{telemetry.domDiffCount || 0}</strong> elemen baru
                    pasca-login.
                  </p>
                </div>
              </div>

              {/* Action Blacklist Active Pill (bottom-right Figma 04) */}
              <div className="flex justify-end pt-4">
                <div className="inline-flex items-center gap-3 rounded-[14px] bg-[#191A23] px-4 py-3 text-white shadow-[4px_4px_0px_0px_#B9FF66]">
                  <Shield className="h-4 w-4 shrink-0 text-[#FE6B6B]" aria-hidden="true" />
                  <div className="leading-tight">
                    <p className="text-[12.5px] font-bold">Action Blacklist aktif</p>
                    <p className="font-mono text-[10.5px] text-[#9A9CA8]">
                      {telemetry.blacklistSkipped || 0} elemen dilewati (logout, keluar, hapus,
                      delete) — sesi &amp; data aman
                    </p>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
