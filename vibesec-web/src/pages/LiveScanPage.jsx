import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  AlertTriangle,
  Check,
  Clock,
  Copy,
  RefreshCw,
  Terminal,
  XCircle,
} from 'lucide-react';
import { AppShell } from '../components/layout/AppShell';
import { copyTextSafely } from '../components/report/AiPromptModal';
import { FailedScanCard, GeneratingReportCard } from '../components/report/ScanEndStateCards';
import { LiveScanMonitor } from '../components/scanner/LiveScanMonitor';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { useAuth } from '../context/AuthContext';
import { apiClient } from '../services/apiClient';
import { createScanSocket } from '../services/socketClient';

function formatMMSS(totalSeconds) {
  const s = Math.max(0, Math.floor(totalSeconds));
  const mm = String(Math.floor(s / 60)).padStart(2, '0');
  const ss = String(s % 60).padStart(2, '0');
  return `${mm}:${ss}`;
}

function formatWibClock(isoString) {
  if (!isoString) return '--:--';
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return '--:--';
  return new Intl.DateTimeFormat('id-ID', {
    timeZone: 'Asia/Jakarta',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).format(d);
}

function formatWibHms(isoString) {
  if (!isoString) return '--:--:--';
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return '--:--:--';
  return new Intl.DateTimeFormat('id-ID', {
    timeZone: 'Asia/Jakarta',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(d);
}

/**
 * Halaman Sesi Scan (/scan/:id):
 * - WAITING_AGENT -> Figma 14 (Menunggu Local Agent + salin perintah CLI + TTL 10 menit)
 * - SCANNING_* / WAITING_USER_LOGIN / GENERATING_REPORT -> Figma 04 (Live Scan Monitor)
 * - CANCELLED / FAILED / COMPLETED -> Ringkasan status (Audit Report penuh dibangun pada Fase F)
 */
export default function LiveScanPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { refreshMe } = useAuth();

  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [scanData, setScanData] = useState(null);
  const [liveState, setLiveState] = useState(null);
  const [agentDisconnected, setAgentDisconnected] = useState(false);

  const [cmdMode, setCmdMode] = useState(() => {
    if (typeof window === 'undefined') return 'local';
    const host = window.location.hostname;
    return host === 'localhost' || host === '127.0.0.1' ? 'local' : 'npx';
  }); // 'local' (npm run agent) | 'npx' (npx vibesec-agent)
  const [copied, setCopied] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [nowTick, setNowTick] = useState(Date.now());

  const socketRef = useRef(null);

  useEffect(() => {
    const timer = window.setInterval(() => setNowTick(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    let mounted = true;

    async function fetchScan() {
      try {
        const { data } = await apiClient.get(`/scans/${id}`);
        if (!mounted) return;
        const payload = data?.data;
        setScanData(payload);
        if (payload?.live) {
          setLiveState(payload.live);
        }
      } catch (err) {
        if (!mounted) return;
        setLoadError(
          err?.response?.data?.message || 'Sesi pemindaian tidak ditemukan atau akses ditolak.'
        );
      } finally {
        if (mounted) setLoading(false);
      }
    }

    fetchScan();
    return () => {
      mounted = false;
    };
  }, [id]);

  const sessionToken = scanData?.session?.sessionToken || null;
  const currentSessionStatus = scanData?.session?.status || null;
  const isTerminalStatus = ['COMPLETED', 'CANCELLED', 'FAILED'].includes(currentSessionStatus);

  // Sambungkan Socket.io ke room scan:<sessionToken> (tetap tersambung selama sesi aktif)
  useEffect(() => {
    if (!sessionToken || isTerminalStatus) {
      return undefined;
    }

    const socket = createScanSocket();
    socketRef.current = socket;

    socket.on('connect', () => {
      socket.emit('dashboard:join', { sessionToken }, (ack) => {
        if (ack?.ok && ack?.state) {
          setLiveState(ack.state);
          setScanData((prev) =>
            prev && ack.state.status
              ? {
                  ...prev,
                  session: {
                    ...prev.session,
                    agentConnected: Boolean(ack.state.agentConnected),
                    status: ack.state.status,
                  },
                }
              : prev
          );
        }
      });
    });

    socket.on('scan:state', (state) => {
      setLiveState(state);
      setAgentDisconnected(Boolean(state.agentDisconnectedAt));
      if (state?.status) {
        setScanData((prev) =>
          prev
            ? {
                ...prev,
                session: {
                  ...prev.session,
                  agentConnected: Boolean(state.agentConnected),
                  status: state.status,
                },
              }
            : prev
        );
      }
    });

    socket.on('scan:agent_joined', (payload) => {
      setAgentDisconnected(false);
      if (payload?.state) {
        setLiveState(payload.state);
      }
      setScanData((prev) =>
        prev
          ? {
              ...prev,
              session: {
                ...prev.session,
                agentConnected: true,
                status:
                  payload?.state?.status === 'WAITING_AGENT'
                    ? 'SCANNING_PRE_AUTH'
                    : payload?.state?.status || 'SCANNING_PRE_AUTH',
              },
            }
          : prev
      );
    });

    socket.on('scan:status_update', (state) => {
      setAgentDisconnected(false);
      setLiveState(state);
      setScanData((prev) =>
        prev ? { ...prev, session: { ...prev.session, status: state.status } } : prev
      );
    });

    socket.on('scan:log', (logEntry) => {
      setLiveState((prev) => {
        const base = prev || { logs: [], counts: { warning: 0, info: 0, pass: 0 } };
        if (base.logs?.some((l) => l.id === logEntry.id)) return base;
        return {
          ...base,
          logs: [...(base.logs || []), logEntry].slice(-200),
        };
      });
    });

    socket.on('scan:counts_update', ({ counts }) => {
      setLiveState((prev) => (prev ? { ...prev, counts } : { counts, logs: [] }));
    });

    socket.on('scan:agent_disconnected', () => {
      setAgentDisconnected(true);
    });

    socket.on('scan:cancelled', ({ reason }) => {
      setScanData((prev) =>
        prev
          ? {
              ...prev,
              session: { ...prev.session, status: 'CANCELLED', errorMessage: reason },
            }
          : prev
      );
      refreshMe();
    });

    socket.on('scan:completed', () => {
      refreshMe();
      navigate(`/scans/${id}/report`, { replace: true });
    });

    socket.connect();

    return () => {
      socket.disconnect();
      socketRef.current = null;
    };
  }, [sessionToken, isTerminalStatus, id, navigate, refreshMe]);

  // Safety-net REST polling tiap 3 detik agar tampilan tidak pernah macet meski Socket.IO terhambat proxy
  useEffect(() => {
    if (!sessionToken || isTerminalStatus) return undefined;

    let cancelled = false;
    const pollTimer = window.setInterval(async () => {
      try {
        const { data } = await apiClient.get(`/scans/${id}`);
        if (cancelled || !data?.success || !data?.data) return;
        const payload = data.data;
        setScanData(payload);
        if (payload.live) {
          setLiveState(payload.live);
          setAgentDisconnected(Boolean(payload.live.agentDisconnectedAt));
        }
        if (payload.session?.status === 'COMPLETED') {
          refreshMe();
          navigate(`/scans/${id}/report`, { replace: true });
        }
      } catch {
        // Abaikan error sementara pada polling cadangan
      }
    }, 3000);

    return () => {
      cancelled = true;
      window.clearInterval(pollTimer);
    };
  }, [sessionToken, isTerminalStatus, id, navigate, refreshMe]);

  async function handleCopyCommand(cmd) {
    const ok = await copyTextSafely(cmd);
    setCopied(ok);
    if (ok) {
      window.setTimeout(() => setCopied(false), 2000);
    }
  }

  async function handleCancelSession() {
    setCancelling(true);
    try {
      await apiClient.post(`/scans/${id}/cancel`, {
        reason: 'Sesi dibatalkan oleh pengguna dari dashboard.',
      });
      await refreshMe();
      setScanData((prev) =>
        prev
          ? {
              ...prev,
              session: {
                ...prev.session,
                status: 'CANCELLED',
                errorMessage: 'Sesi dibatalkan oleh pengguna.',
              },
            }
          : prev
      );
    } finally {
      setCancelling(false);
    }
  }

  function handleResumePostAuth(skipPostAuth = false) {
    const sessionToken = scanData?.session?.sessionToken;
    if (!sessionToken || !socketRef.current) return;
    socketRef.current.emit('dashboard:resume_post_auth', { sessionToken, skipPostAuth });
  }

  async function handleStopActiveScan(savePartial = true) {
    const sessionToken = scanData?.session?.sessionToken;
    if (sessionToken && socketRef.current) {
      socketRef.current.emit('dashboard:stop_scan', { sessionToken, savePartial });
    }
    await handleCancelSession();
  }

  const activeStatusResolved = liveState?.status || scanData?.session?.status;
  useEffect(() => {
    if (activeStatusResolved === 'COMPLETED') {
      navigate(`/scans/${id}/report`, { replace: true });
    }
  }, [activeStatusResolved, id, navigate]);

  if (loading) {
    return (
      <AppShell>
        <div className="flex min-h-[360px] items-center justify-center">
          <div className="rounded-[16px] border-2 border-[#191A23] bg-white px-6 py-4 font-mono text-[13px] font-semibold shadow-[4px_4px_0px_0px_#191A23]">
            Membuka room WebSocket pemindaian...
          </div>
        </div>
      </AppShell>
    );
  }

  if (loadError || !scanData) {
    return (
      <AppShell>
        <Card className="mx-auto max-w-lg space-y-4 p-7 text-center">
          <XCircle className="mx-auto h-10 w-10 text-[#FE6B6B]" aria-hidden="true" />
          <h1 className="text-[22px] font-bold text-[#191A23]">Sesi tidak dapat dibuka</h1>
          <p className="text-[13.5px] text-[#5C5E6B]">{loadError}</p>
          <Button type="button" variant="primary" onClick={() => navigate('/dashboard')}>
            <span>Kembali ke Dashboard</span>
          </Button>
        </Card>
      </AppShell>
    );
  }

  const { session, project, npxCommand, localCommand, findings = [] } = scanData;
  const activeStatus = activeStatusResolved;

  // === COMPLETED -> LANGSUNG BUKA AUDIT REPORT PENUH (FIGMA 05) ===
  if (activeStatus === 'COMPLETED') {
    return (
      <AppShell>
        <div className="flex min-h-[340px] items-center justify-center">
          <div className="rounded-[16px] border-2 border-[#191A23] bg-white px-6 py-4 font-mono text-[13px] font-semibold shadow-[4px_4px_0px_0px_#191A23]">
            Membuka Laporan Audit Keamanan...
          </div>
        </div>
      </AppShell>
    );
  }

  // === GENERATING_REPORT -> FIGMA 16 Card Menyusun Laporan ===
  if (activeStatus === 'GENERATING_REPORT') {
    return (
      <AppShell>
        <div className="py-8">
          <GeneratingReportCard project={project} session={session} liveState={liveState} />
        </div>
      </AppShell>
    );
  }

  // === ACTIVE SCANNING STATES -> FIGMA 04 Live Scan Monitor ===
  if (
    ['SCANNING_PRE_AUTH', 'WAITING_USER_LOGIN', 'SCANNING_POST_AUTH', 'SCANNING_SAST'].includes(
      activeStatus
    )
  ) {
    return (
      <LiveScanMonitor
        session={session}
        project={project}
        liveState={liveState}
        agentDisconnected={agentDisconnected}
        onResumePostAuth={handleResumePostAuth}
        onStopScan={handleStopActiveScan}
        stopping={cancelling}
      />
    );
  }

  // === WAITING_AGENT -> FIGMA 14 Menunggu Local Agent ===
  if (activeStatus === 'WAITING_AGENT') {
    const expiresAtMs = new Date(session.tokenExpiresAt).getTime();
    const startedAtMs = new Date(session.startedAt).getTime();
    const remainingSec = Math.max(0, Math.floor((expiresAtMs - nowTick) / 1000));
    const elapsedSec = Math.max(0, Math.floor((nowTick - startedAtMs) / 1000));
    const isExpired = remainingSec <= 0;
    const displayCommand = cmdMode === 'npx' ? npxCommand : localCommand;

    return (
      <AppShell>
        <div className="space-y-6">
          <header className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23] sm:text-[32px]">
                  Hubungkan local agent
                </h1>
                {session.scanMode === 'HYBRID_DAST_SAST' && (
                  <span className="rounded-[6px] border-[1.5px] border-[#191A23] bg-[#6C5CE7] px-2.5 py-1 font-mono text-[11px] font-bold text-white">
                    HYBRID · DAST + SAST
                  </span>
                )}
              </div>
              <p className="mt-1 text-[14px] text-[#5C5E6B]">
                <strong className="text-[#191A23]">{project.projectName}</strong>, target{' '}
                <code className="font-mono text-[#191A23]">{project.targetUrl}</code>
                {session.scanMode === 'HYBRID_DAST_SAST' &&
                (project.localFolderPath || liveState?.precomputedFolderName) ? (
                  <>
                    {' '}
                    · folder SAST{' '}
                    <code className="font-mono text-[#191A23]">
                      {liveState?.precomputedFolderName || project.localFolderPath}
                    </code>
                  </>
                ) : null}
                . Scan mulai otomatis begitu agent bergabung.
              </p>
            </div>

            <span className="inline-flex items-center gap-2 rounded-full border-[1.5px] border-[#191A23] bg-white px-4 py-2 text-[12.5px] font-semibold text-[#191A23]">
              <span
                className={`h-2 w-2 rounded-full ${
                  isExpired ? 'bg-[#FE6B6B]' : 'bg-[#191A23] animate-pulse'
                }`}
              />
              <span>{isExpired ? 'Token kedaluwarsa' : 'Menunggu agent'}</span>
            </span>
          </header>

          <div className="grid gap-6 xl:grid-cols-12">
            {/* Left Main Instructions Card (Figma 14) */}
            <Card className="p-6 sm:p-8 xl:col-span-8">
              <ol className="space-y-6">
                <li className="flex items-start gap-4">
                  <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-[#191A23] font-mono text-[12px] font-bold text-[#B9FF66]">
                    1
                  </span>
                  <div>
                    <p className="text-[15px] font-bold text-[#191A23]">
                      Buka terminal di laptop yang menjalankan aplikasimu
                    </p>
                    <p className="mt-0.5 text-[13px] text-[#5C5E6B]">
                      Agent harus berjalan di mesin yang sama supaya bisa mengakses localhost.
                    </p>
                  </div>
                </li>

                <li className="flex items-start gap-4">
                  <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-[#191A23] font-mono text-[12px] font-bold text-[#B9FF66]">
                    2
                  </span>
                  <div className="min-w-0 flex-1 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-[15px] font-bold text-[#191A23]">Jalankan perintah ini</p>
                      <div className="inline-flex rounded-[8px] border border-[#191A23] bg-[#F6F6F8] p-0.5 font-mono text-[11px]">
                        <button
                          type="button"
                          onClick={() => setCmdMode('local')}
                          className={`rounded-[6px] px-2.5 py-1 cursor-pointer ${
                            cmdMode === 'local'
                              ? 'bg-[#191A23] font-bold text-[#B9FF66]'
                              : 'text-[#5C5E6B]'
                          }`}
                        >
                          Monorepo Lokal
                        </button>
                        <button
                          type="button"
                          onClick={() => setCmdMode('npx')}
                          className={`rounded-[6px] px-2.5 py-1 cursor-pointer ${
                            cmdMode === 'npx'
                              ? 'bg-[#191A23] font-bold text-[#B9FF66]'
                              : 'text-[#5C5E6B]'
                          }`}
                        >
                          npx
                        </button>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-3 rounded-[14px] bg-[#191A23] px-4 py-3.5 shadow-[4px_4px_0px_0px_#B9FF66]">
                      <code className="min-w-0 flex-1 overflow-x-auto font-mono text-[13.5px] text-white">
                        <span className="mr-2 font-bold text-[#B9FF66]">$</span>
                        {displayCommand}
                      </code>
                      <button
                        type="button"
                        onClick={() => handleCopyCommand(displayCommand)}
                        className="inline-flex shrink-0 items-center gap-1.5 rounded-[8px] border-[1.5px] border-[#191A23] bg-[#B9FF66] px-3 py-1.5 text-[12.5px] font-bold text-[#191A23] cursor-pointer hover:brightness-95"
                      >
                        {copied ? (
                          <Check className="h-3.5 w-3.5 stroke-[2.5]" aria-hidden="true" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                        )}
                        <span>{copied ? 'Disalin' : 'Salin'}</span>
                      </button>
                    </div>

                    <p className="inline-flex items-center gap-1.5 text-[12px] text-[#5C5E6B]">
                      <Clock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>
                        {isExpired
                          ? 'Token sudah melewati batas 10 menit. Buat sesi baru dari dashboard.'
                          : `Token sekali pakai, berlaku 10 menit (sampai ${formatWibClock(
                              session.tokenExpiresAt
                            )} WIB · sisa ${formatMMSS(remainingSec)}).`}
                      </span>
                    </p>
                  </div>
                </li>

                <li className="flex items-start gap-4">
                  <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-[#191A23] font-mono text-[12px] font-bold text-[#B9FF66]">
                    3
                  </span>
                  <div>
                    <p className="text-[15px] font-bold text-[#191A23]">
                      Biarkan terminal terbuka sampai laporan selesai
                    </p>
                    <p className="mt-0.5 text-[13px] text-[#5C5E6B]">
                      {session.scanMode === 'HYBRID_DAST_SAST' &&
                      (displayCommand || '').includes('--pick-dir')
                        ? 'Begitu perintah dijalankan, jendela File Explorer akan otomatis terbuka di laptopmu untuk memilih folder proyek lokal — lalu kamu juga akan diminta login manual jika diperlukan.'
                        : 'Kamu akan diminta login manual di jendela Chromium setelah halaman publik selesai diperiksa.'}
                    </p>
                  </div>
                </li>
              </ol>

              {/* Live Connection Checklist (Figma 14) */}
              <div className="mt-7 space-y-3 rounded-[14px] bg-[#F6F6F8] p-4 text-[13px]">
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-2.5 font-semibold text-[#191A23]">
                    <span className="flex h-5 w-5 items-center justify-center rounded-full bg-[#B9FF66] text-[#191A23]">
                      <Check className="h-3 w-3 stroke-[3]" aria-hidden="true" />
                    </span>
                    <span>Sesi scan dibuat</span>
                  </span>
                  <span className="font-mono text-[11.5px] text-[#5C5E6B]">
                    {formatWibHms(session.startedAt)}
                  </span>
                </div>

                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-2.5 font-semibold text-[#191A23]">
                    <span className="flex h-5 w-5 items-center justify-center rounded-full border-2 border-[#191A23] bg-[#B9FF66]">
                      <span className="h-2 w-2 rounded-full bg-[#191A23]" />
                    </span>
                    <span>Menunggu agent bergabung ke room</span>
                  </span>
                  <span className="font-mono text-[11.5px] text-[#5C5E6B]">
                    {formatMMSS(elapsedSec)}
                  </span>
                </div>

                <div className="flex items-center justify-between gap-2 text-[#9A9CA8]">
                  <span className="flex items-center gap-2.5">
                    <span className="h-5 w-5 rounded-full border border-[#D9DAE0]" />
                    <span>Cek port {project.targetUrl}</span>
                  </span>
                  <span className="font-mono text-[11.5px]">–</span>
                </div>

                <div className="flex items-center justify-between gap-2 text-[#9A9CA8]">
                  <span className="flex items-center gap-2.5">
                    <span className="h-5 w-5 rounded-full border border-[#D9DAE0]" />
                    <span>Chromium siap dan scan dimulai</span>
                  </span>
                  <span className="font-mono text-[11.5px]">–</span>
                </div>
              </div>

              <div className="mt-5 flex flex-wrap items-center justify-between gap-3 pt-1">
                <p className="text-[12px] text-[#5C5E6B]">
                  Kuota baru terpakai setelah laporan selesai dibuat.
                </p>
                <button
                  type="button"
                  disabled={cancelling}
                  onClick={handleCancelSession}
                  className="text-[13px] font-bold text-[#191A23] hover:underline cursor-pointer disabled:opacity-50"
                >
                  {cancelling ? 'Membatalkan...' : 'Batalkan sesi'}
                </button>
              </div>
            </Card>

            {/* Right Terminal Mockup & Troubleshooting Card (Figma 14) */}
            <div className="space-y-5 xl:col-span-4">
              <div className="overflow-hidden rounded-[16px] border-2 border-[#191A23] bg-[#191A23] text-white">
                <div className="flex items-center gap-2 border-b border-[#2C2E3C] bg-[#22232E] px-4 py-2.5">
                  <img src="/landing/window-dots.svg" alt="" className="h-2.5 w-[40px]" />
                  <span className="ml-2 font-mono text-[11px] text-[#9A9CA8]">Terminal</span>
                </div>
                <div className="space-y-2 p-4 font-mono text-[12px] leading-relaxed">
                  <p className="text-[#B9FF66]">$ {displayCommand}</p>
                  <p className="text-[#D9DAE0]">✔ Terhubung ke vibesec-server</p>
                  <p className="text-[#9A9CA8]">
                    ⠋ Bergabung ke room {session.sessionToken}...
                  </p>
                </div>
              </div>

              <Card shadow="md" className="divide-y divide-[#ECECF0] p-5">
                <h2 className="pb-3 text-[15px] font-bold text-[#191A23]">
                  Kalau agent tidak muncul
                </h2>
                <div className="space-y-1 py-3">
                  <p className="flex items-center gap-1.5 text-[13px] font-bold text-[#191A23]">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span className="font-mono">npx: command not found</span>
                  </p>
                  <p className="text-[12px] leading-relaxed text-[#5C5E6B]">
                    Pasang Node.js 18 atau lebih baru, lalu buka terminal baru.
                  </p>
                </div>
                <div className="space-y-1 py-3">
                  <p className="flex items-center gap-1.5 text-[13px] font-bold text-[#191A23]">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>Token kedaluwarsa</span>
                  </p>
                  <p className="text-[12px] leading-relaxed text-[#5C5E6B]">
                    Token hanya berlaku 10 menit. Buat sesi baru dari dashboard.
                  </p>
                </div>
                <div className="space-y-1 pt-3">
                  <p className="flex items-center gap-1.5 text-[13px] font-bold text-[#191A23]">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>Agent tidak bisa terhubung</span>
                  </p>
                  <p className="text-[12px] leading-relaxed text-[#5C5E6B]">
                    Pastikan <code className="font-mono">vibesec-server</code> berjalan di port
                    4000 dan target aplikasi lokal sudah menyala.
                  </p>
                </div>
              </Card>
            </div>
          </div>
        </div>
      </AppShell>
    );
  }

  // === FAILED (Crash Detector — Figma 16) ===
  if (activeStatus === 'FAILED') {
    return (
      <AppShell>
        <div className="py-8">
          <FailedScanCard
            project={project}
            session={session}
            findingsCount={findings.length}
            onViewPartial={findings.length > 0 ? () => navigate(`/scans/${id}/report`) : null}
            onRetryScan={() => navigate('/scan/new')}
          />
        </div>
      </AppShell>
    );
  }

  // === CANCELLED Summary ===
  return (
    <AppShell>
      <Card className="mx-auto max-w-2xl space-y-5 p-8">
        <div className="flex items-center gap-3">
          <span className="flex h-11 w-11 items-center justify-center rounded-full border-2 border-[#191A23] bg-[#F6F6F8]">
            <Terminal className="h-5 w-5" aria-hidden="true" />
          </span>
          <div>
            <p className="font-mono text-[11px] font-bold text-[#5C5E6B]">
              {session.sessionToken} · {activeStatus}
            </p>
            <h1 className="text-[22px] font-bold text-[#191A23]">
              Sesi audit {project.projectName} dibatalkan
            </h1>
          </div>
        </div>

        <p className="text-[14px] leading-relaxed text-[#5C5E6B]">
          {session.errorMessage ||
            'Kuota harianmu tidak terpotong karena sesi belum menyelesaikan laporan.'}
        </p>

        <div className="flex flex-wrap gap-3">
          <Button type="button" variant="primary" onClick={() => navigate('/scan/new')}>
            <RefreshCw className="h-4 w-4 text-[#B9FF66]" aria-hidden="true" />
            <span>Buat sesi audit baru</span>
          </Button>
          <Link
            to="/dashboard"
            className="inline-flex items-center rounded-[12px] border-2 border-[#191A23] bg-white px-5 py-3 text-[14px] font-semibold text-[#191A23] hover:bg-[#F6F6F8]"
          >
            Kembali ke Dashboard
          </Link>
        </div>
      </Card>
    </AppShell>
  );
}
