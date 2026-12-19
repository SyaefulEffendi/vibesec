import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  Ban,
  Check,
  Clock,
  FolderCode,
  FolderOpen,
  Globe,
  Loader2,
  RefreshCw,
  ShieldCheck,
  X,
} from 'lucide-react';
import { Button } from '../ui/Button';
import { Card } from '../ui/Card';
import { useAuth } from '../../context/AuthContext';
import { apiClient } from '../../services/apiClient';
import {
  analyzeCollectedProjectFiles,
  collectFilesFromDirectoryHandle,
  collectFilesFromFileList,
} from '../../utils/browserSastScanner';
import { validateLocalhostUrl } from '../../utils/localhostValidator';

function formatTimeHms(isoString) {
  if (!isoString) return '';
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return '';
  return new Intl.DateTimeFormat('id-ID', {
    timeZone: 'Asia/Jakarta',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(d);
}

/**
 * Quick Scan Setup (Figma 03) + 3 pre-scan edge states (Figma 13):
 * 1. URL bukan localhost (FR-CONN-01) + tombol saran "http://localhost:3000"
 * 2. Port localhost tidak aktif (FR-CONN-02) + perintah start + tombol "Cek lagi"
 * 3. Kuota harian habis (FR-AUTH-03) + info reset 00:00 WIB
 */
export function ScanSetupForm({
  initialProjectName = '',
  initialHostPort = 'localhost:3000',
  initialScanMode = 'DAST_ONLY',
  initialLocalFolderPath = '',
  latestCompletedScanId = null,
}) {
  const { user, quota, activeScanSession, refreshMe } = useAuth();
  const navigate = useNavigate();

  const [projectName, setProjectName] = useState(initialProjectName);
  const [protocol, setProtocol] = useState('http://');
  const [hostPort, setHostPort] = useState(initialHostPort);
  const [scanMode, setScanMode] = useState(
    initialScanMode === 'HYBRID_DAST_SAST' || initialLocalFolderPath
      ? 'HYBRID_DAST_SAST'
      : 'DAST_ONLY'
  );
  const [localFolderPath, setLocalFolderPath] = useState(initialLocalFolderPath);
  const [pickingFolder, setPickingFolder] = useState(false);
  const [browserSast, setBrowserSast] = useState(null);
  const [pickerError, setPickerError] = useState('');
  const dirInputRef = useRef(null);

  const [options, setOptions] = useState({
    backendPortSniffer: true,
    playwrightHeaded: true,
    interactiveLogin: true,
    skipPostAuth: false,
  });

  const [probeState, setProbeState] = useState({
    loading: false,
    checked: false,
    reachable: null,
    latencyMs: null,
    port: 3000,
    checkedAt: null,
  });

  const [submitError, setSubmitError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const fullUrl = `${protocol}${hostPort.trim()}`;
  const urlValidation = validateLocalhostUrl(fullUrl);
  const isAdmin = user?.role === 'ADMIN';
  const remaining = isAdmin ? Infinity : quota?.remaining ?? 5;
  const isQuotaExhausted = !isAdmin && remaining <= 0;

  async function checkPortReachability(target) {
    const check = validateLocalhostUrl(target);
    if (!check.valid) {
      setProbeState({
        loading: false,
        checked: false,
        reachable: null,
        latencyMs: null,
        port: null,
        checkedAt: null,
      });
      return;
    }

    setProbeState((prev) => ({ ...prev, loading: true, port: check.port }));
    try {
      const { data } = await apiClient.post('/scans/check-target', {
        targetUrl: check.normalizedUrl,
      });
      const res = data?.data || {};
      setProbeState({
        loading: false,
        checked: true,
        reachable: Boolean(res.reachable),
        remoteMode: Boolean(res.remoteMode),
        latencyMs: res.latencyMs ?? null,
        port: res.port ?? check.port,
        checkedAt: res.checkedAt || new Date().toISOString(),
      });
    } catch {
      setProbeState({
        loading: false,
        checked: false,
        reachable: null,
        latencyMs: null,
        port: check.port,
        checkedAt: null,
      });
    }
  }

  // Debounced reachability check ketika URL localhost valid
  useEffect(() => {
    if (!urlValidation.valid) {
      setProbeState({
        loading: false,
        checked: false,
        reachable: null,
        latencyMs: null,
        port: null,
        checkedAt: null,
      });
      return undefined;
    }
    const timer = window.setTimeout(() => {
      checkPortReachability(urlValidation.normalizedUrl);
    }, 550);
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fullUrl]);

  function handleOptionToggle(key) {
    setOptions((prev) => {
      if (key === 'skipPostAuth') {
        const nextSkip = !prev.skipPostAuth;
        return { ...prev, skipPostAuth: nextSkip, interactiveLogin: !nextSkip };
      }
      if (key === 'interactiveLogin') {
        const nextInteractive = !prev.interactiveLogin;
        return { ...prev, interactiveLogin: nextInteractive, skipPostAuth: !nextInteractive };
      }
      return { ...prev, [key]: !prev[key] };
    });
  }

  function applyScannedFolderResult(result) {
    if (!result.ok) {
      setBrowserSast(null);
      setPickerError(result.error || 'Folder yang dipilih bukan proyek web yang valid.');
      return;
    }
    setPickerError('');
    setBrowserSast(result);
    setLocalFolderPath('');
  }

  async function handlePickFolder() {
    setPickerError('');

    // 1. Gunakan File System Access API (Chrome/Edge modern -> langsung buka Windows/Mac File Explorer)
    if (typeof window !== 'undefined' && typeof window.showDirectoryPicker === 'function') {
      try {
        const dirHandle = await window.showDirectoryPicker({ mode: 'read' });
        setPickingFolder(true);
        const collected = await collectFilesFromDirectoryHandle(dirHandle);
        const result = analyzeCollectedProjectFiles(collected);
        applyScannedFolderResult(result);
      } catch (err) {
        if (err?.name === 'AbortError') {
          // User menekan Cancel pada File Explorer
          return;
        }
        // Jika showDirectoryPicker gagal karena konteks browser tertentu, fallback ke <input webkitdirectory>
        dirInputRef.current?.click();
      } finally {
        setPickingFolder(false);
      }
      return;
    }

    // 2. Fallback universal (Firefox / Safari / HTTP non-localhost): buka File Manager via input webkitdirectory
    dirInputRef.current?.click();
  }

  async function handleFallbackDirInput(e) {
    const fileList = e.target.files;
    if (!fileList || fileList.length === 0) return;

    setPickingFolder(true);
    setPickerError('');
    try {
      const collected = await collectFilesFromFileList(fileList);
      const result = analyzeCollectedProjectFiles(collected);
      applyScannedFolderResult(result);
    } catch {
      setPickerError('Gagal membaca folder dari File Manager browser.');
    } finally {
      setPickingFolder(false);
      e.target.value = '';
    }
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setSubmitError('');

    if (projectName.trim().length < 2) {
      setSubmitError('Nama proyek wajib diisi minimal 2 karakter.');
      return;
    }

    if (!urlValidation.valid) {
      setSubmitError(urlValidation.error);
      return;
    }

    if (isQuotaExhausted) {
      setSubmitError('Kuota audit hari ini sudah habis (5 dari 5). Reset otomatis pukul 00:00 WIB.');
      return;
    }

    setSubmitting(true);
    try {
      const useBrowserSast = scanMode === 'HYBRID_DAST_SAST' && Boolean(browserSast);
      const { data } = await apiClient.post('/scans', {
        projectName: projectName.trim(),
        targetUrl: urlValidation.normalizedUrl,
        scanMode,
        localFolderPath:
          scanMode === 'HYBRID_DAST_SAST' && !useBrowserSast
            ? localFolderPath.trim() || null
            : null,
        pickFolderViaAgent:
          scanMode === 'HYBRID_DAST_SAST' && !useBrowserSast && !localFolderPath.trim(),
        precomputedSast: useBrowserSast
          ? {
              folderName: browserSast.folderName,
              detectedStack: browserSast.detectedStack,
              filesScanned: browserSast.filesScanned,
              findings: browserSast.findings,
              fingerprint: browserSast.fingerprint,
            }
          : null,
        options,
      });

      const scanId = data?.data?.session?.id;
      await refreshMe();
      if (scanId) {
        navigate(`/scan/${scanId}`);
      }
    } catch (err) {
      const errCode = err?.response?.data?.error;
      const errData = err?.response?.data?.data;
      if (errCode === 'ACTIVE_SCAN_EXISTS' && errData?.activeSession?.id) {
        navigate(`/scan/${errData.activeSession.id}`);
        return;
      }
      setSubmitError(
        err?.response?.data?.message ||
          'Gagal membuat sesi audit. Pastikan vibesec-server aktif.'
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Card className="p-6 sm:p-7">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-[22px] font-bold tracking-[-0.015em] text-[#191A23]">
            Quick Scan Setup
          </h2>
          <p className="mt-0.5 text-[13px] text-[#5C5E6B]">
            {scanMode === 'HYBRID_DAST_SAST'
              ? 'Gabungkan pengujian runtime browser (DAST) + analisis kode lokal (SAST) tanpa upload file.'
              : 'Cukup nama proyek + URL localhost. Tanpa perlu pilih folder kode.'}
          </p>
        </div>
        <span
          className={`rounded-[6px] border-[1.5px] border-[#191A23] px-2.5 py-1 font-mono text-[11px] font-bold ${
            scanMode === 'HYBRID_DAST_SAST'
              ? 'bg-[#6C5CE7] text-white'
              : 'bg-[#B9FF66] text-[#191A23]'
          }`}
        >
          {scanMode === 'HYBRID_DAST_SAST' ? 'HYBRID · DAST + SAST' : 'BLACK-BOX · DAST'}
        </span>
      </div>

      {/* Active scan session notice */}
      {activeScanSession && (
        <div className="mt-5 flex flex-wrap items-center justify-between gap-3 rounded-[14px] border-2 border-[#191A23] bg-[#B9FF66]/35 px-4 py-3 text-[13px]">
          <div>
            <p className="font-bold text-[#191A23]">
              Ada sesi audit aktif ({activeScanSession.session_token})
            </p>
            <p className="text-[12px] text-[#5C5E6B]">
              {activeScanSession.project?.project_name} · {activeScanSession.status}
            </p>
          </div>
          <Link
            to={`/scan/${activeScanSession.id}`}
            className="inline-flex items-center gap-1.5 rounded-[10px] bg-[#191A23] px-3.5 py-2 text-[12.5px] font-semibold text-white"
          >
            <span>Buka sesi aktif</span>
            <span className="text-[#B9FF66]" aria-hidden="true">↗</span>
          </Link>
        </div>
      )}

      {/* Figma 13 State 3: Kuota Harian Habis */}
      {isQuotaExhausted && (
        <div
          role="alert"
          className="mt-5 space-y-3 rounded-[16px] border-2 border-[#191A23] bg-white p-5 shadow-[4px_4px_0px_0px_#191A23]"
        >
          <div className="flex items-center gap-3">
            <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-[10px] border-[1.5px] border-[#191A23] bg-[#F6F6F8]">
              <Clock className="h-5 w-5 text-[#191A23]" aria-hidden="true" />
            </span>
            <div>
              <p className="text-[16px] font-bold text-[#191A23]">Kuota audit hari ini habis</p>
              <p className="text-[12.5px] text-[#5C5E6B]">
                {quota?.used ?? 5} dari {quota?.limit ?? 5} audit sudah dipakai.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-5 gap-1.5" aria-hidden="true">
            {[1, 2, 3, 4, 5].map((i) => (
              <span key={i} className="h-2 rounded-full bg-[#191A23]" />
            ))}
          </div>

          <p className="text-[12.5px] leading-relaxed text-[#5C5E6B]">
            Kuota kembali penuh pukul <strong>00:00 WIB</strong>. Sambil menunggu, terapkan prompt
            perbaikan dari laporan terakhir supaya Re-Scan besok langsung terlihat hasilnya.
          </p>

          {latestCompletedScanId && (
            <Link
              to={`/scan/${latestCompletedScanId}`}
              className="inline-flex items-center gap-2 rounded-[10px] bg-[#191A23] px-4 py-2.5 text-[13px] font-semibold text-white shadow-[3px_3px_0px_0px_#B9FF66]"
            >
              <span className="text-[#B9FF66]" aria-hidden="true">↗</span>
              <span>Buka laporan terakhir</span>
            </Link>
          )}
        </div>
      )}

      <form onSubmit={handleSubmit} className="mt-5 space-y-5" noValidate>
        {/* Mode Audit Selector (Dual-Mode v3.0.0: Pure DAST vs Hybrid DAST + Local SAST) */}
        <fieldset className="space-y-2">
          <legend className="text-[13px] font-semibold text-[#191A23]">Mode Audit</legend>
          <div className="grid gap-3 sm:grid-cols-2">
            <button
              type="button"
              onClick={() => setScanMode('DAST_ONLY')}
              className={`flex items-start gap-3 rounded-[14px] border-2 p-3.5 text-left transition-all cursor-pointer ${
                scanMode === 'DAST_ONLY'
                  ? 'border-[#191A23] bg-[#B9FF66]/35 shadow-[3px_3px_0px_0px_#191A23]'
                  : 'border-[#D9DAE0] bg-white hover:border-[#191A23]'
              }`}
            >
              <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-[8px] border-[1.5px] border-[#191A23] bg-[#191A23] text-[#B9FF66]">
                <Globe className="h-4 w-4" aria-hidden="true" />
              </span>
              <span className="space-y-0.5">
                <span className="block text-[13.5px] font-bold text-[#191A23]">
                  Pure DAST (Black-Box)
                </span>
                <span className="block text-[11.5px] leading-snug text-[#5C5E6B]">
                  Cukup URL localhost. Cepat, menguji runtime browser &amp; API.
                </span>
              </span>
            </button>

            <button
              type="button"
              onClick={() => setScanMode('HYBRID_DAST_SAST')}
              className={`flex items-start gap-3 rounded-[14px] border-2 p-3.5 text-left transition-all cursor-pointer ${
                scanMode === 'HYBRID_DAST_SAST'
                  ? 'border-[#191A23] bg-[#6C5CE7]/12 shadow-[3px_3px_0px_0px_#191A23]'
                  : 'border-[#D9DAE0] bg-white hover:border-[#191A23]'
              }`}
            >
              <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-[8px] border-[1.5px] border-[#191A23] bg-[#6C5CE7] text-white">
                <FolderCode className="h-4 w-4" aria-hidden="true" />
              </span>
              <span className="space-y-0.5">
                <span className="flex flex-wrap items-center gap-1.5 text-[13.5px] font-bold text-[#191A23]">
                  <span>Hybrid (DAST + Local SAST)</span>
                </span>
                <span className="block text-[11.5px] leading-snug text-[#5C5E6B]">
                  Black-Box + White-Box kode lokal (file &amp; baris akurat).
                </span>
              </span>
            </button>
          </div>
        </fieldset>

        {/* Nama Proyek */}
        <div className="space-y-1.5">
          <label htmlFor="scan-project-name" className="block text-[13px] font-semibold text-[#191A23]">
            Nama Proyek
          </label>
          <input
            id="scan-project-name"
            name="projectName"
            type="text"
            value={projectName}
            onChange={(e) => {
              setProjectName(e.target.value);
              if (submitError) setSubmitError('');
            }}
            placeholder="TugasKu — Sistem Pengumpulan Tugas"
            required
            className="min-h-[48px] w-full rounded-[12px] border-2 border-[#191A23] bg-white px-4 py-3 text-[14.5px] text-[#191A23] placeholder:text-[#9A9CA8] focus:shadow-[3px_3px_0px_0px_#B9FF66]"
          />
        </div>

        {/* URL Target */}
        <div className="space-y-2">
          <label htmlFor="scan-target-url" className="block text-[13px] font-semibold text-[#191A23]">
            URL Target, hanya localhost / 127.0.0.1
          </label>

          <div
            className={`flex flex-wrap items-center overflow-hidden rounded-[12px] border-2 bg-white sm:flex-nowrap ${
              hostPort.trim() && !urlValidation.valid ? 'border-[#FE6B6B]' : 'border-[#191A23]'
            }`}
          >
            <select
              aria-label="Protokol target"
              value={protocol}
              onChange={(e) => setProtocol(e.target.value)}
              className="min-h-[48px] border-r-[1.5px] border-[#191A23] bg-[#F6F6F8] px-3 font-mono text-[13px] font-medium text-[#5C5E6B] focus:outline-none"
            >
              <option value="http://">http://</option>
              <option value="https://">https://</option>
            </select>

            <input
              id="scan-target-url"
              name="targetHostPort"
              type="text"
              value={hostPort}
              onChange={(e) => {
                // Jika user menempel full URL (http://localhost:3000), pisahkan otomatis
                const val = e.target.value.trim();
                if (val.startsWith('http://')) {
                  setProtocol('http://');
                  setHostPort(val.slice(7));
                } else if (val.startsWith('https://')) {
                  setProtocol('https://');
                  setHostPort(val.slice(8));
                } else {
                  setHostPort(e.target.value);
                }
                if (submitError) setSubmitError('');
              }}
              placeholder="localhost:3000"
              spellCheck={false}
              autoCapitalize="none"
              autoCorrect="off"
              required
              className="min-h-[48px] min-w-0 flex-1 px-3.5 py-2.5 font-mono text-[14px] text-[#191A23] placeholder:text-[#9A9CA8] focus:outline-none"
            />

            {/* Live reachability pill inside input bar (Figma 03 & 13) */}
            {urlValidation.valid && (
              <div className="px-2.5 py-1.5">
                {probeState.loading ? (
                  <span className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#D9DAE0] bg-[#F6F6F8] px-2.5 py-1 font-mono text-[11px] text-[#5C5E6B]">
                    Mengecek port...
                  </span>
                ) : probeState.checked && probeState.reachable ? (
                  <span className="inline-flex items-center gap-1.5 rounded-[8px] border-[1.5px] border-[#191A23] bg-[#B9FF66]/45 px-2.5 py-1 font-mono text-[11px] font-semibold text-[#191A23]">
                    <span className="h-2 w-2 rounded-full bg-[#B9FF66] ring-1 ring-[#191A23]" />
                    <span>
                      {probeState.remoteMode
                        ? `Port ${probeState.port} Valid (Dicek Agent)`
                        : `Port ${probeState.port} Aktif Listening${
                            probeState.latencyMs ? `, ${probeState.latencyMs} ms` : ''
                          }`}
                    </span>
                  </span>
                ) : probeState.checked && probeState.reachable === false ? (
                  <span className="inline-flex items-center gap-1.5 rounded-[8px] bg-[#F6F6F8] px-2.5 py-1 font-mono text-[11px] font-semibold text-[#191A23]">
                    <AlertTriangle className="h-3.5 w-3.5 text-[#191A23]" aria-hidden="true" />
                    <span>Port {probeState.port} tidak merespons</span>
                  </span>
                ) : null}
              </div>
            )}
          </div>

          {/* Live validation checklist (Figma 03) */}
          {urlValidation.valid ? (
            <div className="space-y-1 pt-0.5 font-mono text-[11.5px] text-[#5C5E6B]">
              <p className="flex flex-wrap items-center gap-x-4 gap-y-1">
                <span className="inline-flex items-center gap-1 text-[#191A23]">
                  <Check className="h-3.5 w-3.5 stroke-[2.5]" aria-hidden="true" /> protokol{' '}
                  {protocol.replace('://', '')}
                </span>
                <span className="inline-flex items-center gap-1 text-[#191A23]">
                  <Check className="h-3.5 w-3.5 stroke-[2.5]" aria-hidden="true" /> host lokal valid
                </span>
                <span className="inline-flex items-center gap-1 text-[#191A23]">
                  <Check className="h-3.5 w-3.5 stroke-[2.5]" aria-hidden="true" /> port{' '}
                  {urlValidation.port} (1–65535)
                </span>
              </p>
              <p className="inline-flex items-center gap-1 text-[#9A9CA8]">
                <X className="h-3 w-3" aria-hidden="true" /> example.com → ditolak otomatis (khusus localhost)
              </p>
            </div>
          ) : (
            /* Figma 13 State 1: URL bukan localhost */
            hostPort.trim() && (
              <div
                role="alert"
                className="space-y-2.5 rounded-[12px] border-[1.5px] border-[#191A23] bg-[#FFF5F5] p-3.5 text-[12.5px] text-[#191A23]"
              >
                <div className="flex items-start gap-2">
                  <Ban className="mt-0.5 h-4 w-4 shrink-0 text-[#FE6B6B]" aria-hidden="true" />
                  <p className="leading-relaxed">{urlValidation.error}</p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-[12px] text-[#5C5E6B]">Maksudmu:</span>
                  <button
                    type="button"
                    onClick={() => {
                      setProtocol('http://');
                      setHostPort('localhost:3000');
                    }}
                    className="rounded-[8px] border-[1.5px] border-[#191A23] bg-[#B9FF66] px-2.5 py-1 font-mono text-[12px] font-bold text-[#191A23] cursor-pointer hover:brightness-95"
                  >
                    http://localhost:3000
                  </button>
                </div>
              </div>
            )
          )}

          {/* Figma 13 State 2: Port localhost tidak aktif */}
          {urlValidation.valid && probeState.checked && probeState.reachable === false && (
            <div className="space-y-3 rounded-[14px] border border-[#D9DAE0] bg-[#F6F6F8] p-4">
              <p className="text-[12.5px] text-[#5C5E6B]">
                Server lokalmu belum menyala. Jalankan perintah start proyekmu di terminal lain:
              </p>
              <div className="flex flex-wrap gap-2">
                <code className="rounded-[8px] bg-[#191A23] px-2.5 py-1 font-mono text-[11.5px] text-[#B9FF66]">
                  npm run dev
                </code>
                <code className="rounded-[8px] bg-[#191A23] px-2.5 py-1 font-mono text-[11.5px] text-[#B9FF66]">
                  php artisan serve --port={probeState.port}
                </code>
                <code className="rounded-[8px] bg-[#191A23] px-2.5 py-1 font-mono text-[11.5px] text-[#B9FF66]">
                  python manage.py runserver {probeState.port}
                </code>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <Button
                  type="button"
                  variant="primary"
                  size="sm"
                  disabled={probeState.loading}
                  onClick={() => checkPortReachability(urlValidation.normalizedUrl)}
                >
                  <RefreshCw className="h-3.5 w-3.5 text-[#B9FF66]" aria-hidden="true" />
                  <span>Cek lagi</span>
                </Button>
                {probeState.checkedAt && (
                  <span className="text-[11.5px] text-[#5C5E6B]">
                    Dicek terakhir {formatTimeHms(probeState.checkedAt)}, tidak ada respons dalam
                    2,5 detik.
                  </span>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Path Folder Proyek Lokal (hanya muncul saat mode Hybrid) */}
        {scanMode === 'HYBRID_DAST_SAST' && (
          <div className="space-y-2 rounded-[14px] border-2 border-[#191A23] bg-[#F6F6F8] p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label
                htmlFor="scan-local-folder"
                className="flex items-center gap-1.5 text-[13px] font-bold text-[#191A23]"
              >
                <FolderCode className="h-4 w-4 text-[#6C5CE7]" aria-hidden="true" />
                <span>Path Folder Proyek Lokal (untuk Local SAST)</span>
              </label>
              <span className="rounded-[5px] border border-[#191A23] bg-white px-2 py-0.5 font-mono text-[10px] font-semibold text-[#191A23]">
                ZERO-UPLOAD PRIVACY
              </span>
            </div>

            {/* Hidden fallback input untuk browser tanpa showDirectoryPicker */}
            <input
              ref={dirInputRef}
              type="file"
              webkitdirectory=""
              directory=""
              multiple
              onChange={handleFallbackDirInput}
              className="hidden"
              tabIndex={-1}
              aria-hidden="true"
            />

            <div className="flex flex-col gap-2 sm:flex-row">
              <input
                id="scan-local-folder"
                name="localFolderPath"
                type="text"
                value={localFolderPath}
                onChange={(e) => {
                  setLocalFolderPath(e.target.value);
                  if (e.target.value.trim()) {
                    setBrowserSast(null);
                    setPickerError('');
                  }
                }}
                placeholder={
                  browserSast
                    ? `Folder terpilih: ${browserSast.folderName} (klik Ganti Folder untuk ubah)`
                    : 'Klik tombol Pilih Folder di kanan, atau tempel path proyek...'
                }
                spellCheck={false}
                className="min-h-[46px] min-w-0 flex-1 rounded-[10px] border-2 border-[#191A23] bg-white px-3.5 py-2.5 font-mono text-[13px] text-[#191A23] placeholder:text-[#9A9CA8] focus:shadow-[3px_3px_0px_0px_#6C5CE7]"
              />

              <button
                type="button"
                disabled={pickingFolder}
                onClick={handlePickFolder}
                title="Buka File Manager untuk memilih folder proyek lokal"
                aria-label="Pilih folder proyek lokal dari File Manager"
                className={`inline-flex min-h-[46px] shrink-0 items-center justify-center gap-2 rounded-[10px] border-2 border-[#191A23] px-4 py-2.5 text-[13px] font-bold transition-all cursor-pointer disabled:opacity-60 ${
                  browserSast
                    ? 'bg-[#6C5CE7] text-white shadow-[3px_3px_0px_0px_#191A23] hover:brightness-110'
                    : 'bg-[#B9FF66] text-[#191A23] shadow-[3px_3px_0px_0px_#191A23] hover:brightness-95'
                }`}
              >
                {pickingFolder ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <FolderOpen className="h-4 w-4" aria-hidden="true" />
                )}
                <span>
                  {pickingFolder
                    ? 'Memindai lokal...'
                    : browserSast
                      ? 'Ganti Folder'
                      : 'Pilih Folder'}
                </span>
              </button>
            </div>

            {browserSast && (
              <div
                role="status"
                aria-live="polite"
                className="flex flex-wrap items-center justify-between gap-2 rounded-[10px] border-[1.5px] border-[#191A23] bg-[#B9FF66]/45 px-3.5 py-2.5 text-[12px] text-[#191A23]"
              >
                <div className="flex items-start gap-2">
                  <Check className="mt-0.5 h-4 w-4 shrink-0 stroke-[2.5]" aria-hidden="true" />
                  <div className="leading-snug">
                    <p className="font-bold">
                      Folder terpilih:{' '}
                      <code className="font-mono">{browserSast.folderName}</code> (
                      {browserSast.detectedStack})
                    </p>
                    <p className="text-[11.5px] text-[#191A23]/80">
                      {browserSast.filesScanned} file kode dipindai lokal di browser (
                      {browserSast.durationMs} ms) · 0 file kode di-upload ke server.
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setBrowserSast(null)}
                  aria-label="Hapus folder terpilih"
                  className="inline-flex h-7 w-7 items-center justify-center rounded-[7px] border border-[#191A23] bg-white text-[#191A23] hover:bg-[#F6F6F8] cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            )}

            {pickerError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-[10px] border-[1.5px] border-[#191A23] bg-[#FFF2F2] px-3 py-2 text-[12px] font-medium text-[#191A23]"
              >
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#FE6B6B]" aria-hidden="true" />
                <span>{pickerError}</span>
              </div>
            )}

            <p className="flex items-start gap-1.5 text-[11.5px] leading-relaxed text-[#5C5E6B]">
              <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#191A23]" aria-hidden="true" />
              <span>
                Klik <strong>Pilih Folder</strong> untuk membuka File Manager langsung — kode
                dibaca 100% lokal di perangkatmu (<code className="font-mono">node_modules</code>,{' '}
                <code className="font-mono">vendor</code>, <code className="font-mono">.git</code>{' '}
                otomatis dilewati). Tidak ada file kode utuh yang di-upload; hanya ±4 baris tersensor
                yang dipakai untuk AI Fix Prompt.
              </span>
            </p>
          </div>
        )}

        {/* Opsi Pemindaian (2×2 grid persis Figma 03) */}
        <fieldset className="space-y-2.5">
          <legend className="text-[13px] font-semibold text-[#191A23]">Opsi Pemindaian</legend>

          <div className="grid gap-3 sm:grid-cols-2">
            <label
              className={`flex cursor-pointer items-start gap-3 rounded-[12px] border-[1.5px] p-3.5 transition-colors ${
                options.backendPortSniffer
                  ? 'border-[#191A23] bg-white'
                  : 'border-[#D9DAE0] bg-[#F6F6F8]'
              }`}
            >
              <input
                type="checkbox"
                checked={options.backendPortSniffer}
                onChange={() => handleOptionToggle('backendPortSniffer')}
                className="mt-0.5 h-4 w-4 shrink-0 rounded-[4px] border-2 border-[#191A23] accent-[#191A23]"
              />
              <span className="space-y-0.5">
                <span className="block text-[13px] font-semibold text-[#191A23]">
                  Backend Port Sniffer
                </span>
                <span className="block text-[11.5px] leading-snug text-[#5C5E6B]">
                  Deteksi API lain (:5000, :8000) dari network traffic
                </span>
              </span>
            </label>

            <label
              className={`flex cursor-pointer items-start gap-3 rounded-[12px] border-[1.5px] p-3.5 transition-colors ${
                options.playwrightHeaded
                  ? 'border-[#191A23] bg-white'
                  : 'border-[#D9DAE0] bg-[#F6F6F8]'
              }`}
            >
              <input
                type="checkbox"
                checked={options.playwrightHeaded}
                onChange={() => handleOptionToggle('playwrightHeaded')}
                className="mt-0.5 h-4 w-4 shrink-0 rounded-[4px] border-2 border-[#191A23] accent-[#191A23]"
              />
              <span className="space-y-0.5">
                <span className="block text-[13px] font-semibold text-[#191A23]">
                  Playwright headed + bounding box
                </span>
                <span className="block text-[11.5px] leading-snug text-[#5C5E6B]">
                  Chromium terbuka, elemen diuji disorot
                </span>
              </span>
            </label>

            <label
              className={`flex cursor-pointer items-start gap-3 rounded-[12px] border-[1.5px] p-3.5 transition-colors ${
                options.interactiveLogin
                  ? 'border-[#191A23] bg-white'
                  : 'border-[#D9DAE0] bg-[#F6F6F8]'
              }`}
            >
              <input
                type="checkbox"
                checked={options.interactiveLogin}
                onChange={() => handleOptionToggle('interactiveLogin')}
                className="mt-0.5 h-4 w-4 shrink-0 rounded-[4px] border-2 border-[#191A23] accent-[#191A23]"
              />
              <span className="space-y-0.5">
                <span className="block text-[13px] font-semibold text-[#191A23]">
                  Jeda login manual
                </span>
                <span className="block text-[11.5px] leading-snug text-[#5C5E6B]">
                  Robot berhenti, kamu login, lalu lanjut ke halaman privat
                </span>
              </span>
            </label>

            <label
              className={`flex cursor-pointer items-start gap-3 rounded-[12px] border-[1.5px] p-3.5 transition-colors ${
                options.skipPostAuth
                  ? 'border-[#191A23] bg-white'
                  : 'border-[#D9DAE0] bg-[#F6F6F8]'
              }`}
            >
              <input
                type="checkbox"
                checked={options.skipPostAuth}
                onChange={() => handleOptionToggle('skipPostAuth')}
                className="mt-0.5 h-4 w-4 shrink-0 rounded-[4px] border-2 border-[#191A23] accent-[#191A23]"
              />
              <span className="space-y-0.5">
                <span className="block text-[13px] font-semibold text-[#191A23]">
                  Lewati: aplikasi tanpa login
                </span>
                <span className="block text-[11.5px] leading-snug text-[#5C5E6B]">
                  Hanya periksa halaman publik tanpa sesi login
                </span>
              </span>
            </label>
          </div>
        </fieldset>

        {submitError && (
          <div
            role="alert"
            className="rounded-[12px] border-[1.5px] border-[#191A23] bg-[#FFF2F2] px-4 py-3 text-[13px] text-[#191A23]"
          >
            {submitError}
          </div>
        )}

        <div className="flex flex-wrap items-center gap-4 pt-1">
          <Button
            type="submit"
            variant="primary"
            disabled={submitting || isQuotaExhausted || !urlValidation.valid}
          >
            <span>
              {submitting
                ? 'Membuat sesi audit...'
                : scanMode === 'HYBRID_DAST_SAST'
                  ? 'Mulai Audit Hybrid'
                  : 'Mulai Audit DAST'}
            </span>
            <span className="font-bold text-[#B9FF66]" aria-hidden="true">↗</span>
          </Button>
          <p className="text-[12.5px] text-[#5C5E6B]">
            {isAdmin
              ? 'Kuota tanpa batas (role: ADMIN)'
              : isQuotaExhausted
                ? 'Kuota hari ini habis (reset 00:00 WIB)'
                : `Memakai 1 dari ${remaining} kuota tersisa hari ini`}
          </p>
        </div>
      </form>
    </Card>
  );
}
