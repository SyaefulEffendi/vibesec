import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  ArrowUpRight,
  Check,
  Code2,
  Download,
  Maximize2,
  XCircle,
  Zap,
} from 'lucide-react';
import { AppShell } from '../components/layout/AppShell';
import { AiPromptModal, copyTextSafely } from '../components/report/AiPromptModal';
import { CodeSnippetBlock } from '../components/report/CodeSnippetBlock';
import { FallbackNoticeCard } from '../components/report/ScanEndStateCards';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { OwaspTag } from '../components/ui/OwaspTag';
import { ScoreGauge } from '../components/ui/ScoreGauge';
import { StatusBadge } from '../components/ui/StatusBadge';
import { apiClient } from '../services/apiClient';

const CORE_OWASP_CODES = ['A01', 'A02', 'A03', 'A04', 'A05', 'A07', 'A08', 'A09'];
const ALL_OWASP_2025_ORDER = ['A01', 'A02', 'A03', 'A04', 'A05', 'A06', 'A07', 'A08', 'A09', 'A10'];
const SEVERITY_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, NONE: 4 };
const STATUS_ORDER = { PERINGATAN: 0, INFO: 1, LULUS: 2 };
const SEVERITY_PENALTY = { CRITICAL: 25, HIGH: 15, MEDIUM: 7, LOW: 0, NONE: 0 };
const TARGET_IDES = ['Cursor', 'Copilot', 'Windsurf', 'Antigravity', 'Claude'];

function owaspShort(category) {
  return String(category || '').slice(0, 3);
}

function formatWibDateTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '-';
  return (
    new Intl.DateTimeFormat('id-ID', {
      timeZone: 'Asia/Jakarta',
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    }).format(d) + ' WIB'
  );
}

function formatStampDate(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const dd = String(d.getDate()).padStart(2, '0');
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const yyyy = d.getFullYear();
  return `${dd}.${mm}.${yyyy}`;
}

function splitRecommendationSteps(text = '') {
  const raw = String(text || '').trim();
  if (!raw) return [];
  // Pisahkan jika sudah bernomor "1. ... 2. ..." atau baris baru
  const byNumber = raw
    .split(/(?:^|\n|\s)(?=\d+\.\s+)/)
    .map((s) => s.replace(/^\d+\.\s*/, '').trim())
    .filter(Boolean);
  if (byNumber.length > 1) return byNumber.slice(0, 5);

  const bySentence = raw
    .split(/(?<=[.!])\s+(?=[A-Z])/)
    .map((s) => s.trim())
    .filter(Boolean);
  return bySentence.slice(0, 4);
}

function extractHostPort(urlStr) {
  try {
    const u = new URL(urlStr);
    return u.host;
  } catch {
    return 'localhost:3000';
  }
}

/**
 * Figma 05 — Audit Report & Gemini AI Remediation
 * Menampilkan skor keamanan, breakdown rasio, stempel verifikasi, daftar temuan interaktif,
 * panel remediasi Gemini 2.5 Flash (split-screen), AiPromptModal (Figma 18), & fallback retry (Figma 16).
 */
export default function ScanReportPage() {
  const { id } = useParams();
  const navigate = useNavigate();

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [data, setData] = useState(null);

  const [statusFilter, setStatusFilter] = useState('ALL');
  const [sourceFilter, setSourceFilter] = useState('ALL');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('severity');
  const [selectedFindingId, setSelectedFindingId] = useState(null);

  const [modalOpen, setModalOpen] = useState(false);
  const [inlineCopied, setInlineCopied] = useState(false);
  const [toastMessage, setToastMessage] = useState('');

  const [retryingGemini, setRetryingGemini] = useState(false);
  const [retryError, setRetryError] = useState('');
  const [retrySuccess, setRetrySuccess] = useState('');

  useEffect(() => {
    let mounted = true;
    async function load() {
      setLoading(true);
      setError('');
      try {
        const res = await apiClient.get(`/scans/${id}`);
        if (!mounted) return;
        const payload = res.data?.data;
        setData(payload);
        if (payload?.findings?.length > 0) {
          setSelectedFindingId(payload.findings[0].id);
        }
      } catch (err) {
        if (!mounted) return;
        setError(err?.response?.data?.message || 'Laporan audit tidak ditemukan.');
      } finally {
        if (mounted) setLoading(false);
      }
    }
    load();
    return () => {
      mounted = false;
    };
  }, [id]);

  const findings = useMemo(() => data?.findings || [], [data]);
  const visibleOwaspCodes = useMemo(() => {
    const present = new Set(CORE_OWASP_CODES);
    for (const f of findings) {
      const code = owaspShort(f.owasp_category);
      if (code) present.add(code);
    }
    return ALL_OWASP_2025_ORDER.filter((c) => present.has(c));
  }, [findings]);
  const coveredCategoryCount = useMemo(() => {
    const present = new Set(findings.map((f) => owaspShort(f.owasp_category)).filter(Boolean));
    return present.size || CORE_OWASP_CODES.length;
  }, [findings]);
  const sastFindingsCount = useMemo(
    () => findings.filter((f) => f.detection_source === 'SAST').length,
    [findings]
  );
  const dastFindingsCount = findings.length - sastFindingsCount;

  const filteredFindings = useMemo(() => {
    const list = findings.filter((f) => {
      if (statusFilter !== 'ALL' && f.status_badge !== statusFilter) return false;
      if (sourceFilter !== 'ALL') {
        const src = f.detection_source === 'SAST' ? 'SAST' : 'DAST';
        if (src !== sourceFilter) return false;
      }
      if (categoryFilter !== 'ALL' && owaspShort(f.owasp_category) !== categoryFilter) return false;
      return true;
    });

    return [...list].sort((a, b) => {
      if (sortBy === 'category') {
        return a.owasp_category.localeCompare(b.owasp_category);
      }
      if (sortBy === 'status') {
        return (STATUS_ORDER[a.status_badge] ?? 9) - (STATUS_ORDER[b.status_badge] ?? 9);
      }
      const stDiff = (STATUS_ORDER[a.status_badge] ?? 9) - (STATUS_ORDER[b.status_badge] ?? 9);
      if (stDiff !== 0) return stDiff;
      return (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    });
  }, [findings, statusFilter, sourceFilter, categoryFilter, sortBy]);

  const activeFinding = useMemo(() => {
    return (
      filteredFindings.find((f) => f.id === selectedFindingId) ||
      filteredFindings[0] ||
      findings[0] ||
      null
    );
  }, [filteredFindings, findings, selectedFindingId]);

  async function handleCopyInlinePrompt(finding) {
    if (!finding?.ai_fix_prompt) return;
    const ok = await copyTextSafely(finding.ai_fix_prompt);
    if (ok) {
      setInlineCopied(true);
      setToastMessage('Prompt Perbaikan AI berhasil disalin — siap tempel ke Cursor/Copilot!');
      apiClient.post(`/scans/${id}/track-prompt-copy`).catch(() => {});
      window.setTimeout(() => {
        setInlineCopied(false);
        setToastMessage('');
      }, 2400);
    }
  }

  async function handleRetryGemini() {
    setRetryingGemini(true);
    setRetryError('');
    setRetrySuccess('');
    try {
      const res = await apiClient.post(`/scans/${id}/retry-gemini`);
      const updated = res.data?.data;
      setData((prev) =>
        prev
          ? {
              ...prev,
              session: {
                ...prev.session,
                llmSource: updated.llmSource,
                llmModelUsed: updated.llmModelUsed,
                fallbackCount: 0,
              },
              findings: updated.findings,
            }
          : prev
      );
      setRetrySuccess('Berhasil diperbarui oleh VibeSec Agent!');
    } catch (err) {
      setRetryError(
        err?.response?.data?.message || 'Gagal menghubungi VibeSec Agent saat ini.'
      );
    } finally {
      setRetryingGemini(false);
    }
  }

  if (loading) {
    return (
      <AppShell>
        <div className="flex min-h-[380px] items-center justify-center">
          <div className="rounded-[16px] border-2 border-[#191A23] bg-white px-6 py-4 font-mono text-[13px] font-semibold shadow-[4px_4px_0px_0px_#191A23]">
            Memuat laporan audit keamanan...
          </div>
        </div>
      </AppShell>
    );
  }

  if (error || !data) {
    return (
      <AppShell>
        <Card className="mx-auto max-w-lg space-y-4 p-7 text-center">
          <XCircle className="mx-auto h-10 w-10 text-[#FE6B6B]" aria-hidden="true" />
          <h1 className="text-[22px] font-bold text-[#191A23]">Laporan tidak ditemukan</h1>
          <p className="text-[13.5px] text-[#5C5E6B]">{error}</p>
          <Button type="button" variant="primary" onClick={() => navigate('/dashboard')}>
            Kembali ke Dashboard
          </Button>
        </Card>
      </AppShell>
    );
  }

  const { session, project, scoreBreakdown, geminiConfigured } = data;
  const totalChecks = findings.length;
  const wCount = session.warningCount || 0;
  const iCount = session.infoCount || 0;
  const pCount = session.passCount || 0;
  const ratioTotal = Math.max(1, wCount + iCount + pCount);

  const isHybridReport =
    session.scanMode === 'HYBRID_DAST_SAST' || sastFindingsCount > 0;
  const isFallbackReport = session.llmSource === 'FALLBACK' || (session.fallbackCount || 0) > 0;
  const recSteps = splitRecommendationSteps(activeFinding?.recommendation || '');

  return (
    <AppShell>
      <div className="space-y-6">
        {/* === TOP HEADER (Figma 05) === */}
        <header className="flex flex-wrap items-end justify-between gap-4">
          <div className="space-y-1.5">
            <nav aria-label="Breadcrumb" className="font-mono text-[12px] text-[#5C5E6B]">
              <Link to="/history" className="hover:text-[#191A23] hover:underline">
                Riwayat Audit
              </Link>
              <span className="mx-2">/</span>
              <span className="text-[#191A23]">{project.projectName}</span>
              <span className="mx-2">/</span>
              <span>Scan #{session.scanNumber}</span>
            </nav>
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23] sm:text-[32px]">
                {isHybridReport
                  ? 'Laporan Audit Hybrid (DAST + SAST)'
                  : 'Laporan Audit Keamanan DAST'}
              </h1>
              <span
                className={`rounded-[6px] border-[1.5px] border-[#191A23] px-2.5 py-1 font-mono text-[11px] font-bold ${
                  isHybridReport ? 'bg-[#6C5CE7] text-white' : 'bg-[#B9FF66] text-[#191A23]'
                }`}
              >
                {isHybridReport ? 'HYBRID · DAST + SAST' : 'PURE DAST'}
              </span>
            </div>
            <p className="font-mono text-[12px] text-[#5C5E6B]">
              {formatWibDateTime(session.completedAt || session.startedAt)}, session{' '}
              {session.sessionToken}, OWASP Top 10:2025
              {isHybridReport && session.sastFilesScanned
                ? ` · ${session.sastFilesScanned} file SAST dipindai lokal`
                : ' runtime'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 no-print">
            <Button type="button" variant="ghost" size="sm" onClick={() => window.print()}>
              <span>Unduh PDF</span>
              <Download className="h-4 w-4" aria-hidden="true" />
            </Button>
            <Button
              type="button"
              variant="primary"
              size="sm"
              onClick={() =>
                navigate('/scan/new', {
                  state: {
                    presetName: project.projectName,
                    presetHostPort: extractHostPort(project.targetUrl),
                    presetScanMode: isHybridReport ? 'HYBRID_DAST_SAST' : 'DAST_ONLY',
                    presetLocalFolderPath: project.localFolderPath || '',
                  },
                })
              }
            >
              <span>Re-Scan Proyek</span>
              <ArrowUpRight className="h-4 w-4 text-[#B9FF66]" aria-hidden="true" />
            </Button>
          </div>
        </header>

        {/* === EXECUTIVE SUMMARY (3 CARDS + STAMPER — Figma 05) === */}
        <section aria-label="Ringkasan eksekutif audit" className="grid gap-5 xl:grid-cols-12">
          {/* Card 1: Dark Executive Score Card + Verified Stamp */}
          <div className="relative rounded-[20px] bg-[#191A23] p-6 text-white xl:col-span-5">
            <div className="flex flex-wrap items-center gap-5">
              <ScoreGauge
                score={session.securityScore}
                grade={session.securityGrade}
                showLegend={false}
                size={146}
              />

              <div className="min-w-[165px] flex-1 space-y-2.5">
                <p className="text-[12px] font-medium text-[#9A9CA8]">Skor keamanan</p>
                <div className="flex items-center gap-3">
                  <span
                    className={`flex h-[52px] w-[52px] items-center justify-center rounded-[12px] border-2 border-white text-[30px] font-bold leading-none ${
                      session.securityScore < 40
                        ? 'bg-[#FE6B6B] text-[#191A23]'
                        : 'bg-[#B9FF66] text-[#191A23]'
                    }`}
                  >
                    {session.securityGrade}
                  </span>
                  <div>
                    <p className="text-[18px] font-bold leading-tight text-white">
                      Grade {session.securityGrade}
                    </p>
                    <p className="font-mono text-[11px] text-[#9A9CA8]">
                      rentang {scoreBreakdown?.gradeRange || '0–100'}
                    </p>
                  </div>
                </div>
                <p className="text-[12px] leading-relaxed text-[#9A9CA8]">
                  {scoreBreakdown?.summaryText ||
                    `${wCount} celah ditemukan pada pemeriksaan ini.`}
                </p>
              </div>
            </div>

            {/* Tilted Stempel Verifikasi VibeSec (Figma 05) */}
            <div className="mt-4 inline-flex rotate-2 items-center gap-2.5 rounded-[14px] border-2 border-[#191A23] bg-white px-3 py-2 text-[#191A23] shadow-[3px_3px_0px_0px_#B9FF66]">
              <img
                src="/brand/logo-emblem.png"
                alt=""
                className="h-9 w-9 object-contain"
                aria-hidden="true"
              />
              <div className="font-mono leading-tight">
                <p className="text-[10.5px] font-bold">
                  {isHybridReport ? 'VERIFIED HYBRID SCAN' : 'VERIFIED DAST SCAN'}
                </p>
                <p className="text-[9.5px] text-[#5C5E6B]">
                  {session.sessionToken}, {formatStampDate(session.completedAt || session.startedAt)}
                </p>
                <p className="text-[9.5px] font-semibold text-[#191A23]">
                  {isHybridReport ? 'localhost + zero-upload ✓' : 'localhost-only ✓'}
                </p>
              </div>
            </div>
          </div>

          {/* Card 2: Breakdown Status & Ratio Bar */}
          <Card className="flex flex-col justify-between gap-4 p-6 xl:col-span-4">
            <p className="text-[12.5px] font-medium text-[#5C5E6B]">
              {totalChecks} pemeriksaan dari {coveredCategoryCount} kategori OWASP 2025
            </p>

            <div className="grid grid-cols-3 gap-3">
              <div className="space-y-1.5">
                <StatusBadge status="PERINGATAN" />
                <p className="text-[38px] font-bold leading-none tracking-[-0.03em] text-[#191A23]">
                  {wCount}
                </p>
              </div>
              <div className="space-y-1.5">
                <StatusBadge status="INFO" />
                <p className="text-[38px] font-bold leading-none tracking-[-0.03em] text-[#191A23]">
                  {iCount}
                </p>
              </div>
              <div className="space-y-1.5">
                <StatusBadge status="LULUS" />
                <p className="text-[38px] font-bold leading-none tracking-[-0.03em] text-[#191A23]">
                  {pCount}
                </p>
              </div>
            </div>

            <div className="space-y-2">
              <div
                className="flex h-[14px] w-full overflow-hidden rounded-[7px] border-[1.5px] border-[#191A23]"
                aria-label={`Rasio: ${wCount} Peringatan, ${iCount} Info, ${pCount} Lulus`}
              >
                {wCount > 0 && (
                  <div
                    className="h-full bg-[#191A23]"
                    style={{ width: `${(wCount / ratioTotal) * 100}%` }}
                  />
                )}
                {iCount > 0 && (
                  <div
                    className="h-full border-x border-[#191A23] bg-white"
                    style={{ width: `${(iCount / ratioTotal) * 100}%` }}
                  />
                )}
                {pCount > 0 && (
                  <div
                    className="h-full bg-[#B9FF66]"
                    style={{ width: `${(pCount / ratioTotal) * 100}%` }}
                  />
                )}
              </div>
              <p className="text-[12px] text-[#5C5E6B]">
                Info tidak mengurangi skor. Lulus disertai alasan & verifikasi.
              </p>
            </div>
          </Card>

          {/* Card 3: Target Metadata */}
          <Card className="flex flex-col justify-between gap-2.5 p-5 xl:col-span-3">
            <p className="text-[12px] font-medium text-[#5C5E6B]">Target</p>
            <dl className="space-y-2 font-mono text-[11.5px]">
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[#5C5E6B]">Frontend</dt>
                <dd className="truncate font-medium text-[#191A23]">{project.targetUrl}</dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[#5C5E6B]">Backend API</dt>
                <dd className="truncate font-semibold text-[#6C5CE7]">
                  {project.backendPort ? `localhost:${project.backendPort}, auto` : 'tidak terdeteksi'}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[#5C5E6B]">Durasi scan</dt>
                <dd className="font-medium text-[#191A23]">
                  {session.durationSeconds ? `${session.durationSeconds} dtk` : '-'}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[#5C5E6B]">Rumus skor</dt>
                <dd className="truncate font-medium text-[#191A23]">
                  {scoreBreakdown?.formulaText || `${session.securityScore}/100`}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[#5C5E6B]">Engine</dt>
                <dd className="truncate font-medium text-[#191A23]">
                  {isHybridReport ? 'Playwright + AST/SAST' : 'Chromium, Playwright'}
                </dd>
              </div>
              {isHybridReport && (
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-[#5C5E6B]">Local SAST</dt>
                  <dd className="truncate font-semibold text-[#6C5CE7]">
                    {session.sastFilesScanned || 0} file
                    {project.detectedStack ? ` · ${project.detectedStack}` : ''}
                  </dd>
                </div>
              )}
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[#5C5E6B]">AI Engine</dt>
                <dd className="truncate font-medium text-[#191A23]">
                  VibeSec Agent
                  {totalChecks > 0 ? `, ${session.cacheHitCount || 0}/${totalChecks} cache` : ''}
                </dd>
              </div>
            </dl>
          </Card>
        </section>

        {/* === FALLBACK BANNER + TULIS ULANG DENGAN GEMINI (Figma 16) === */}
        {isFallbackReport && (
          <FallbackNoticeCard
            geminiConfigured={geminiConfigured}
            retrying={retryingGemini}
            retryError={retryError}
            retrySuccess={retrySuccess}
            onRetryGemini={handleRetryGemini}
          />
        )}

        {/* === FILTER & SORT BAR (Figma 05) === */}
        <section
          aria-label="Filter dan pengurutan temuan"
          className="flex flex-wrap items-center justify-between gap-3 no-print"
        >
          <div className="flex flex-wrap items-center gap-2">
            {[
              { key: 'ALL', label: `Semua (${totalChecks})` },
              { key: 'PERINGATAN', label: `Peringatan (${wCount})` },
              { key: 'INFO', label: `Info (${iCount})` },
              { key: 'LULUS', label: `Lulus (${pCount})` },
            ].map((tab) => {
              const active = statusFilter === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  onClick={() => setStatusFilter(tab.key)}
                  className={`rounded-[10px] border-2 border-[#191A23] px-4 py-2 text-[13px] font-semibold cursor-pointer transition-colors ${
                    active
                      ? 'bg-[#191A23] text-[#B9FF66]'
                      : 'bg-white text-[#191A23] hover:bg-[#F6F6F8]'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
            {sastFindingsCount > 0 && (
              <div className="flex items-center gap-1 rounded-[10px] border-2 border-[#191A23] bg-white p-0.5">
                {[
                  { key: 'ALL', label: 'Semua' },
                  { key: 'DAST', label: `DAST (${dastFindingsCount})` },
                  { key: 'SAST', label: `SAST (${sastFindingsCount})` },
                ].map((src) => (
                  <button
                    key={src.key}
                    type="button"
                    onClick={() => setSourceFilter(src.key)}
                    className={`rounded-[7px] px-2.5 py-1 font-mono text-[11px] font-bold cursor-pointer transition-colors ${
                      sourceFilter === src.key
                        ? src.key === 'SAST'
                          ? 'bg-[#6C5CE7] text-white'
                          : 'bg-[#191A23] text-[#B9FF66]'
                        : 'text-[#5C5E6B] hover:text-[#191A23]'
                    }`}
                  >
                    {src.label}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[12px] text-[#5C5E6B]">Kategori:</span>
            <button
              type="button"
              onClick={() => setCategoryFilter('ALL')}
              className={`rounded-[6px] border-[1.5px] border-[#191A23] px-2 py-1 font-mono text-[11px] font-bold cursor-pointer ${
                categoryFilter === 'ALL' ? 'bg-[#B9FF66] text-[#191A23]' : 'bg-white text-[#191A23]'
              }`}
            >
              Semua
            </button>
            {visibleOwaspCodes.map((code) => (
              <button
                key={code}
                type="button"
                onClick={() => setCategoryFilter(categoryFilter === code ? 'ALL' : code)}
                className={`rounded-[6px] border-[1.5px] border-[#191A23] px-2 py-1 font-mono text-[11px] font-bold cursor-pointer ${
                  categoryFilter === code
                    ? 'bg-[#B9FF66] text-[#191A23]'
                    : 'bg-white text-[#191A23] hover:bg-[#F6F6F8]'
                }`}
              >
                {code}
              </button>
            ))}

            <label className="ml-2 inline-flex items-center gap-1.5 text-[12px] font-medium text-[#191A23]">
              <span>Urut:</span>
              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value)}
                className="rounded-[8px] border-[1.5px] border-[#191A23] bg-white px-2.5 py-1 text-[12px] font-semibold text-[#191A23]"
              >
                <option value="severity">Keparahan</option>
                <option value="category">Kategori OWASP</option>
                <option value="status">Status</option>
              </select>
            </label>
          </div>
        </section>

        {/* === SPLIT SCREEN: FINDINGS LIST (LEFT) + GEMINI REMEDIATION DRAWER (RIGHT) (Figma 05) === */}
        <section className="grid items-start gap-6 xl:grid-cols-12">
          {/* Left Findings List */}
          <div className="space-y-3 xl:col-span-7">
            {filteredFindings.length === 0 ? (
              <Card shadow="md" className="p-8 text-center">
                <p className="text-[15px] font-bold text-[#191A23]">
                  Tidak ada temuan yang cocok dengan filter ini.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setStatusFilter('ALL');
                    setSourceFilter('ALL');
                    setCategoryFilter('ALL');
                  }}
                  className="mt-3 rounded-[10px] border-2 border-[#191A23] bg-[#B9FF66] px-4 py-2 text-[13px] font-bold text-[#191A23] cursor-pointer"
                >
                  Reset Filter
                </button>
              </Card>
            ) : (
              filteredFindings.map((item) => {
                const isSelected = activeFinding?.id === item.id;
                const penalty =
                  item.status_badge === 'PERINGATAN' ? SEVERITY_PENALTY[item.severity] ?? 0 : 0;
                const badgeText =
                  item.status_badge === 'PERINGATAN'
                    ? `${item.severity}, −${penalty}`
                    : `${item.status_badge}, 0`;

                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSelectedFindingId(item.id)}
                    className={`block w-full rounded-[16px] bg-white p-4 text-left transition-all cursor-pointer ${
                      isSelected
                        ? 'border-[2.5px] border-[#191A23] shadow-[5px_5px_0px_0px_#B9FF66]'
                        : 'border-[1.5px] border-[#D9DAE0] hover:border-[#191A23]'
                    }`}
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge status={item.status_badge} />
                      <OwaspTag category={item.owasp_category} />
                      <span
                        className={`rounded-[6px] border border-[#191A23] px-2 py-1 font-mono text-[10px] font-bold ${
                          item.detection_source === 'SAST'
                            ? 'bg-[#6C5CE7] text-white'
                            : 'bg-[#191A23] text-[#B9FF66]'
                        }`}
                      >
                        {item.detection_source === 'SAST' ? 'SAST · CODE' : 'DAST'}
                      </span>
                      <span
                        className={`rounded-[6px] border border-[#191A23] px-2 py-1 font-mono text-[10.5px] font-bold text-[#191A23] ${
                          item.status_badge === 'LULUS' ? 'bg-[#B9FF66]/35' : 'bg-white'
                        }`}
                      >
                        {badgeText}
                      </span>
                      {isSelected && (
                        <span className="font-mono text-[10.5px] font-bold text-[#6C5CE7]">
                          ▶ dibuka di panel VibeSec Agent
                        </span>
                      )}
                    </div>

                    <p className="mt-2.5 text-[15px] font-semibold leading-snug text-[#191A23]">
                      {item.check_title}
                    </p>

                    {item.file_path && (
                      <div className="mt-2 inline-flex max-w-full items-center gap-1.5 rounded-[8px] border border-[#6C5CE7]/40 bg-[#6C5CE7]/10 px-2.5 py-1 font-mono text-[11px] font-semibold text-[#191A23]">
                        <Code2 className="h-3.5 w-3.5 shrink-0 text-[#6C5CE7]" aria-hidden="true" />
                        <span className="truncate">
                          {item.file_path}
                          {item.line_number ? `:${item.line_number}` : ''}
                        </span>
                      </div>
                    )}

                    {(item.evidence_payload || item.technical_detail) && (
                      <div className="mt-2.5 rounded-[10px] border border-[#D9DAE0] bg-[#F6F6F8] px-3 py-2 font-mono text-[11px] leading-relaxed text-[#191A23]">
                        {item.target_url && (
                          <p className="truncate font-semibold">{item.target_url}</p>
                        )}
                        <p className="line-clamp-2 text-[#5C5E6B]">
                          {item.evidence_payload || item.technical_detail}
                        </p>
                      </div>
                    )}

                    <div className="mt-2.5 flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-[10.5px] text-[#5C5E6B]">
                        {item.file_path
                          ? `${item.file_path}${item.line_number ? `:${item.line_number}` : ''}`
                          : item.element_selector || item.target_origin || item.rule_code}
                      </span>
                      <span className="shrink-0 text-[12px] font-semibold text-[#191A23]">
                        Detail →
                      </span>
                    </div>
                  </button>
                );
              })
            )}
          </div>

          {/* Right Sticky Remediation Panel (Figma 05 — Drawer Gemini 2.5 Flash) */}
          <div className="xl:sticky xl:top-6 xl:col-span-5">
            {activeFinding ? (
              <div className="overflow-hidden rounded-[20px] border-2 border-[#191A23] bg-white shadow-[6px_6px_0px_0px_#191A23]">
                {/* Dark Drawer Header */}
                <div className="flex items-center justify-between gap-2 bg-[#191A23] px-5 py-3.5 text-white">
                  <div className="flex items-center gap-2">
                    <Zap className="h-4 w-4 text-[#B9FF66]" aria-hidden="true" />
                    <span className="text-[14px] font-bold">VibeSec Agent</span>
                  </div>
                  <span className="rounded-[6px] bg-[#2A2B36] px-2.5 py-1 font-mono text-[10.5px] text-[#B9FF66]">
                    {activeFinding.llm_source === 'GEMINI'
                      ? 'VibeSec Agent · AI'
                      : activeFinding.llm_source === 'CACHE'
                        ? 'Cache Hit · hemat kuota'
                        : 'Basis pengetahuan lokal'}
                  </span>
                </div>

                {/* Drawer Body */}
                <div className="space-y-4 p-5">
                  <div className="flex flex-wrap items-center gap-2">
                    <OwaspTag category={activeFinding.owasp_category} />
                    <span
                      className={`rounded-[6px] border border-[#191A23] px-2 py-0.5 font-mono text-[10px] font-bold ${
                        activeFinding.detection_source === 'SAST'
                          ? 'bg-[#6C5CE7] text-white'
                          : 'bg-[#191A23] text-[#B9FF66]'
                      }`}
                    >
                      {activeFinding.detection_source === 'SAST' ? 'SAST · WHITE-BOX' : 'DAST · BLACK-BOX'}
                    </span>
                    <h2 className="text-[15px] font-bold leading-snug text-[#191A23]">
                      {activeFinding.check_title}
                    </h2>
                  </div>

                  {/* Penjelasan bahasa awam */}
                  <div className="space-y-1">
                    <h3 className="text-[12px] font-medium text-[#5C5E6B]">
                      Penjelasan bahasa awam
                    </h3>
                    <p className="text-[13px] leading-relaxed text-[#191A23]">
                      {activeFinding.plain_explanation}
                    </p>
                  </div>

                  {/* Potongan Kode Sumber (Local SAST — ±4 baris tersensor) */}
                  {activeFinding.code_snippet && (
                    <div className="space-y-1.5">
                      <h3 className="text-[12px] font-medium text-[#5C5E6B]">
                        Lokasi kode sumber (Local SAST)
                      </h3>
                      <CodeSnippetBlock
                        filePath={activeFinding.file_path}
                        lineNumber={activeFinding.line_number}
                        codeSnippet={activeFinding.code_snippet}
                      />
                    </div>
                  )}

                  {/* Bukti teknis */}
                  <div className="space-y-1.5">
                    <h3 className="text-[12px] font-medium text-[#5C5E6B]">Bukti teknis</h3>
                    <div className="space-y-1 rounded-[12px] bg-[#191A23] p-3.5 font-mono text-[11px] leading-relaxed">
                      {activeFinding.target_url && (
                        <p className="break-all text-[#B9FF66]">{activeFinding.target_url}</p>
                      )}
                      <p className="break-words text-white">{activeFinding.technical_detail}</p>
                      {activeFinding.evidence_payload && (
                        <p className="break-words text-[#FE6B6B]">
                          {activeFinding.evidence_payload}
                        </p>
                      )}
                      {activeFinding.element_selector && (
                        <p className="text-[#9A9CA8]">
                          selector: {activeFinding.element_selector}
                        </p>
                      )}
                    </div>
                  </div>

                  {/* Rekomendasi perbaikan bernomor */}
                  {recSteps.length > 0 && (
                    <div className="space-y-2">
                      <h3 className="text-[12px] font-medium text-[#5C5E6B]">
                        Rekomendasi perbaikan
                      </h3>
                      <ol className="space-y-2">
                        {recSteps.map((step, idx) => (
                          <li key={idx} className="flex items-start gap-2.5">
                            <span className="mt-0.5 flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full bg-[#191A23] font-mono text-[10px] font-bold text-[#B9FF66]">
                              {idx + 1}
                            </span>
                            <span className="text-[13px] leading-relaxed text-[#191A23]">
                              {step}
                            </span>
                          </li>
                        ))}
                      </ol>
                    </div>
                  )}

                  {/* Acid Lime AI Fix Prompt Box (Figma 05 & 18) */}
                  {activeFinding.ai_fix_prompt ? (
                    <div className="space-y-3 rounded-[16px] border-2 border-[#191A23] bg-[#B9FF66] p-4 shadow-[5px_5px_0px_0px_#191A23]">
                      <div className="flex items-center justify-between gap-2 text-[#191A23]">
                        <span className="text-[13.5px] font-bold">
                          Prompt Siap Paste ke Cursor / Copilot
                        </span>
                        <span className="font-mono text-[10.5px]">
                          {activeFinding.ai_fix_prompt.length} karakter
                        </span>
                      </div>

                      <div className="rounded-[10px] border-[1.5px] border-[#191A23] bg-white p-3">
                        <p className="whitespace-pre-wrap break-words font-mono text-[11.5px] leading-relaxed text-[#191A23]">
                          {activeFinding.ai_fix_prompt}
                        </p>
                      </div>

                      <div className="flex items-center gap-2 no-print">
                        <button
                          type="button"
                          onClick={() => handleCopyInlinePrompt(activeFinding)}
                          className="inline-flex flex-1 items-center justify-center gap-2 rounded-[12px] bg-[#191A23] px-4 py-3 text-[13.5px] font-bold text-[#B9FF66] shadow-[3px_3px_0px_0px_#FFFFFF] hover:brightness-110 cursor-pointer"
                        >
                          {inlineCopied ? (
                            <>
                              <Check className="h-4 w-4 stroke-[2.5]" aria-hidden="true" />
                              <span>Prompt Disalin!</span>
                            </>
                          ) : (
                            <>
                              <Zap className="h-4 w-4" aria-hidden="true" />
                              <span>Salin Prompt Perbaikan AI (1-Click)</span>
                            </>
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => setModalOpen(true)}
                          aria-label="Buka modal prompt ukuran penuh"
                          title="Buka tampilan penuh"
                          className="flex h-[46px] w-[46px] shrink-0 items-center justify-center rounded-[12px] border-2 border-[#191A23] bg-white text-[#191A23] hover:bg-[#F6F6F8] cursor-pointer"
                        >
                          <Maximize2 className="h-4 w-4" aria-hidden="true" />
                        </button>
                      </div>

                      <div className="flex flex-wrap gap-1.5">
                        {TARGET_IDES.map((ide) => (
                          <span
                            key={ide}
                            className="rounded-full border border-[#191A23] px-2 py-0.5 font-mono text-[10px] text-[#191A23]"
                          >
                            {ide}
                          </span>
                        ))}
                      </div>
                    </div>
                  ) : (
                    <div className="rounded-[14px] border-[1.5px] border-[#191A23] bg-[#F6F6F8] p-4 text-[12.5px] text-[#191A23]">
                      <strong>Status LULUS:</strong> Tidak dibutuhkan prompt perbaikan untuk aspek
                      keamanan ini.
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <Card shadow="md" className="p-6 text-[13px] text-[#5C5E6B]">
                Pilih salah satu temuan di sebelah kiri untuk melihat analisis lengkap dan AI Fix
                Prompt.
              </Card>
            )}
          </div>
        </section>
      </div>

      {/* Live region toast when copying inline */}
      <div
        role="status"
        aria-live="polite"
        className={`fixed right-6 bottom-6 z-50 rounded-[14px] border-2 border-[#191A23] bg-[#191A23] px-5 py-3 text-[13px] font-bold text-[#B9FF66] shadow-[4px_4px_0px_0px_#B9FF66] transition-opacity duration-200 no-print ${
          toastMessage ? 'opacity-100' : 'pointer-events-none opacity-0'
        }`}
      >
        {toastMessage}
      </div>

      {/* Figma 18 — Full AiPromptModal */}
      <AiPromptModal
        open={modalOpen}
        finding={activeFinding}
        onClose={() => setModalOpen(false)}
        onCopied={() => {
          apiClient.post(`/scans/${id}/track-prompt-copy`).catch(() => {});
        }}
      />
    </AppShell>
  );
}
