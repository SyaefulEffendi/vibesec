import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { ArrowRight, ArrowUpRight, BarChart3, Check, X } from 'lucide-react';
import { AppShell } from '../components/layout/AppShell';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { StatusBadge } from '../components/ui/StatusBadge';
import { apiClient } from '../services/apiClient';

function owaspShort(cat) {
  return String(cat || '').slice(0, 3);
}

function formatShortDate(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '-';
  return new Intl.DateTimeFormat('id-ID', {
    timeZone: 'Asia/Jakarta',
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).format(d);
}

function formatStampDate(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return `${String(d.getDate()).padStart(2, '0')}.${String(d.getMonth() + 1).padStart(
    2,
    '0'
  )}.${d.getFullYear()}`;
}

function LightGauge({ score, accent = '#191A23' }) {
  const clamped = Math.max(0, Math.min(100, Math.round(Number(score || 0))));
  return (
    <div className="vibesec-progress-ring-wrapper shrink-0">
      <progress
        value={clamped}
        max={100}
        aria-label={`Skor keamanan ${clamped} persen`}
        className="vibesec-progress-ring"
        style={{
          '--value': clamped,
          '--size': '136px',
          '--thickness': '15px',
          '--track-color': '#ECECF0',
          '--fill-color': accent,
        }}
      />
      <div
        className="pointer-events-none absolute flex flex-col items-center justify-center leading-none"
        aria-hidden="true"
      >
        <span className="text-[36px] font-bold tracking-[-0.03em] text-[#191A23]">
          {clamped}%
        </span>
        <span className="mt-1 font-mono text-[11px] text-[#5C5E6B]">skor</span>
      </div>
    </div>
  );
}

/**
 * Figma 06 — Before vs After Comparison (Validasi Sidang TA)
 * Head-to-head Scan #1 (awal) vs Scan #2 (re-scan) + Delta Pill + Matriks Verifikasi OWASP.
 */
export default function BeforeAfterPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [loadingProjects, setLoadingProjects] = useState(true);
  const [projects, setProjects] = useState([]);
  const [selectedProjectId, setSelectedProjectId] = useState(searchParams.get('project') || '');

  const [loadingCompare, setLoadingCompare] = useState(false);
  const [compareData, setCompareData] = useState(null);
  const [beforeId, setBeforeId] = useState('');
  const [afterId, setAfterId] = useState('');

  useEffect(() => {
    let mounted = true;
    async function loadProjects() {
      try {
        const { data } = await apiClient.get('/projects');
        if (!mounted) return;
        const list = data?.data?.projects || [];
        setProjects(list);

        const paramProj = searchParams.get('project');
        if (paramProj && list.some((p) => p.id === paramProj)) {
          setSelectedProjectId(paramProj);
        } else {
          // Prioritaskan proyek yang sudah punya >= 2 audit selesai agar langsung terlihat komparasinya
          const preferred = list.find((p) => p.completedScans >= 2) || list[0];
          if (preferred) setSelectedProjectId(preferred.id);
        }
      } finally {
        if (mounted) setLoadingProjects(false);
      }
    }
    loadProjects();
    return () => {
      mounted = false;
    };
  }, [searchParams]);

  useEffect(() => {
    if (!selectedProjectId) return undefined;
    let mounted = true;

    async function loadCompare() {
      setLoadingCompare(true);
      try {
        const params = new URLSearchParams();
        if (beforeId) params.set('before', beforeId);
        if (afterId) params.set('after', afterId);
        const query = params.toString() ? `?${params.toString()}` : '';
        const { data } = await apiClient.get(`/projects/${selectedProjectId}/compare${query}`);
        if (!mounted) return;
        setCompareData(data?.data || null);
      } finally {
        if (mounted) setLoadingCompare(false);
      }
    }

    loadCompare();
    return () => {
      mounted = false;
    };
  }, [selectedProjectId, beforeId, afterId]);

  function handleChangeProject(nextId) {
    setSelectedProjectId(nextId);
    setBeforeId('');
    setAfterId('');
    setSearchParams({ project: nextId });
  }

  return (
    <AppShell>
      <div className="space-y-6">
        {/* === TOP HEADER (Figma 06) === */}
        <header className="flex flex-wrap items-end justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded-[6px] border-[1.5px] border-[#191A23] bg-[#B9FF66] px-2.5 py-1 text-[12px] font-semibold text-[#191A23]">
                Validasi sidang TA
              </span>
              <span className="font-mono text-[12px] text-[#5C5E6B]">
                Komparasi hasil audit sebelum &amp; sesudah perbaikan
              </span>
            </div>

            <h1 className="text-[28px] font-bold leading-tight tracking-[-0.03em] text-[#191A23] sm:text-[36px]">
              Before vs After
              {compareData?.project?.projectName ? `: ${compareData.project.projectName}` : ''}
            </h1>

            {compareData?.comparable ? (
              <p className="max-w-2xl text-[13.5px] leading-relaxed text-[#5C5E6B]">
                Scan #{compareData.before.scanNumber} (
                {formatShortDate(compareData.before.completedAt)}) dibandingkan Re-Scan #
                {compareData.after.scanNumber} ({formatShortDate(compareData.after.completedAt)}).
                Target sama: <code className="font-mono text-[#191A23]">{compareData.project.targetUrl}</code>.
              </p>
            ) : (
              <p className="max-w-2xl text-[13.5px] text-[#5C5E6B]">
                Bandingkan hasil audit pertama dengan Re-Scan setelah menerapkan AI Fix Prompt untuk
                lampiran validasi Sidang Tugas Akhir.
              </p>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {/* Tilted Security Stamp (Figma 06) */}
            {compareData?.comparable && (
              <div className="hidden rotate-3 items-center gap-2.5 rounded-[16px] border-[2.5px] border-[#191A23] bg-white px-3.5 py-2.5 shadow-[4px_4px_0px_0px_#191A23] lg:flex">
                <img
                  src="/brand/logo-emblem.png"
                  alt=""
                  className="h-10 w-10 object-contain"
                  aria-hidden="true"
                />
                <div className="font-mono leading-tight">
                  <p className="text-[11.5px] font-bold text-[#191A23]">SECURITY STAMP</p>
                  <p className="text-[10.5px] text-[#191A23]">
                    Re-Scan, Grade {compareData.after.securityGrade}
                  </p>
                  <p className="text-[9.5px] text-[#5C5E6B]">
                    {compareData.after.sessionToken}, {formatStampDate(compareData.after.completedAt)}
                  </p>
                </div>
              </div>
            )}

            <div className="flex flex-wrap items-center gap-2.5 no-print">
              <Link
                to="/history"
                className="inline-flex items-center gap-2 rounded-[12px] border-2 border-[#191A23] bg-white px-4 py-2.5 text-[14px] font-semibold text-[#191A23] hover:bg-[#F6F6F8]"
              >
                <span>Lihat Riwayat</span>
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </Link>
              {compareData?.comparable && (
                <Button type="button" variant="primary" size="sm" onClick={() => window.print()}>
                  <span>Ekspor Lampiran PDF</span>
                  <ArrowUpRight className="h-4 w-4 text-[#B9FF66]" aria-hidden="true" />
                </Button>
              )}
            </div>
          </div>
        </header>

        {/* Selector Bar (Project + Scan Before/After) */}
        {projects.length > 0 && (
          <div className="flex flex-wrap items-center gap-3 rounded-[16px] border-2 border-[#191A23] bg-white px-4 py-3 shadow-[4px_4px_0px_0px_#191A23] no-print">
            <label className="flex items-center gap-2 text-[12.5px] font-semibold text-[#191A23]">
              <span>Proyek:</span>
              <select
                value={selectedProjectId}
                onChange={(e) => handleChangeProject(e.target.value)}
                className="rounded-[8px] border-[1.5px] border-[#191A23] bg-[#F6F6F8] px-3 py-1.5 font-semibold text-[#191A23]"
              >
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.projectName} ({p.completedScans} scan selesai)
                  </option>
                ))}
              </select>
            </label>

            {compareData?.availableScans?.length >= 2 && (
              <>
                <label className="flex items-center gap-2 text-[12.5px] font-semibold text-[#191A23]">
                  <span>Before:</span>
                  <select
                    value={beforeId || compareData.before?.id || ''}
                    onChange={(e) => setBeforeId(e.target.value)}
                    className="rounded-[8px] border-[1.5px] border-[#191A23] bg-[#F6F6F8] px-2.5 py-1.5 font-mono text-[12px]"
                  >
                    {compareData.availableScans.map((s) => (
                      <option key={s.id} value={s.id}>
                        Scan #{s.scanNumber} ({s.securityScore}% · {s.securityGrade})
                      </option>
                    ))}
                  </select>
                </label>

                <label className="flex items-center gap-2 text-[12.5px] font-semibold text-[#191A23]">
                  <span>After:</span>
                  <select
                    value={afterId || compareData.after?.id || ''}
                    onChange={(e) => setAfterId(e.target.value)}
                    className="rounded-[8px] border-[1.5px] border-[#191A23] bg-[#F6F6F8] px-2.5 py-1.5 font-mono text-[12px]"
                  >
                    {compareData.availableScans.map((s) => (
                      <option key={s.id} value={s.id}>
                        Scan #{s.scanNumber} ({s.securityScore}% · {s.securityGrade})
                      </option>
                    ))}
                  </select>
                </label>
              </>
            )}
          </div>
        )}

        {loadingProjects || loadingCompare ? (
          <div className="flex min-h-[280px] items-center justify-center">
            <div className="rounded-[16px] border-2 border-[#191A23] bg-white px-6 py-4 font-mono text-[13px] font-semibold shadow-[4px_4px_0px_0px_#191A23]">
              Menyusun perbandingan Before vs After...
            </div>
          </div>
        ) : !compareData?.comparable ? (
          <Card className="mx-auto max-w-2xl space-y-4 p-8 text-center">
            <BarChart3 className="mx-auto h-10 w-10 text-[#9A9CA8]" aria-hidden="true" />
            <h2 className="text-[20px] font-bold text-[#191A23]">
              Butuh minimal 2 sesi audit selesai pada proyek yang sama
            </h2>
            <p className="text-[13.5px] leading-relaxed text-[#5C5E6B]">
              Jalankan <strong>Scan #1 (Before)</strong> pada proyek lokalmu (atau{' '}
              <code className="font-mono text-[#191A23]">vulnerable-test-app</code>), terapkan
              prompt perbaikan VibeSec Agent, lalu jalankan <strong>Re-Scan #2 (After)</strong> untuk
              memunculkan perbandingan skor dan Matriks Verifikasi OWASP.
            </p>
            <Button type="button" variant="primary" onClick={() => navigate('/scan/new')}>
              <span>Mulai Re-Scan Sekarang</span>
              <ArrowUpRight className="h-4 w-4 text-[#B9FF66]" aria-hidden="true" />
            </Button>
          </Card>
        ) : (
          <>
            {/* === HEAD-TO-HEAD 3-COLUMN COMPARISON (Figma 06) === */}
            <section aria-label="Perbandingan langsung Before vs After" className="grid items-center gap-6 xl:grid-cols-12">
              {/* LEFT CARD: SCAN BEFORE */}
              <div className="overflow-hidden rounded-[20px] border-2 border-[#191A23] bg-white shadow-[6px_6px_0px_0px_#191A23] xl:col-span-5">
                <div className="flex items-center justify-between bg-[#191A23] px-5 py-2.5 text-white">
                  <span className="text-[12px] font-semibold">
                    Scan #{compareData.before.scanNumber} (awal)
                  </span>
                  <span className="font-mono text-[11px] text-[#D9DAE0]">
                    {formatShortDate(compareData.before.completedAt)}
                  </span>
                </div>

                <div className="space-y-4 p-5">
                  <div className="flex flex-wrap items-center gap-4">
                    <LightGauge score={compareData.before.securityScore} accent="#191A23" />
                    <div className="space-y-2.5">
                      <div className="flex items-center gap-2.5">
                        <span className="flex h-12 w-12 items-center justify-center rounded-[12px] border-2 border-[#191A23] bg-[#191A23] text-[26px] font-bold text-white">
                          {compareData.before.securityGrade}
                        </span>
                        <span className="text-[18px] font-bold text-[#191A23]">
                          Grade {compareData.before.securityGrade}
                        </span>
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        <StatusBadge status="PERINGATAN" count={compareData.before.warningCount} />
                        <StatusBadge status="INFO" count={compareData.before.infoCount} />
                        <StatusBadge status="LULUS" count={compareData.before.passCount} />
                      </div>
                    </div>
                  </div>

                  <ul className="space-y-2 pt-1">
                    {compareData.matrix
                      .filter((r) => r.beforeStatus === 'PERINGATAN')
                      .slice(0, 6)
                      .map((row) => (
                        <li key={row.ruleCode} className="flex items-center gap-2.5 text-[12.5px]">
                          <span className="flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-[6px] border-[1.5px] border-[#191A23] bg-[#191A23] text-white">
                            <X className="h-3 w-3 stroke-[3]" aria-hidden="true" />
                          </span>
                          <span className="rounded-[4px] bg-[#191A23] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#B9FF66]">
                            {owaspShort(row.owaspCategory)}
                          </span>
                          <span className="min-w-0 flex-1 truncate text-[#191A23]">
                            {row.checkTitle}
                          </span>
                          <span className="shrink-0 font-mono text-[11px] font-bold text-[#191A23]">
                            −{row.beforePenalty}
                          </span>
                        </li>
                      ))}
                  </ul>
                </div>
              </div>

              {/* CENTER CARD: DARK DELTA PILL (Figma 06) */}
              <div className="flex flex-col items-center gap-3.5 rounded-[24px] bg-[#191A23] p-6 text-center text-white shadow-[6px_6px_0px_0px_#B9FF66] xl:col-span-2">
                <p className="text-[12px] font-medium text-[#9A9CA8]">Peningkatan skor</p>
                <div className="rounded-full border-2 border-white bg-[#B9FF66] px-4 py-1.5 text-[26px] font-bold tracking-[-0.02em] text-[#191A23]">
                  {compareData.delta.scoreDelta >= 0 ? '+' : ''}
                  {compareData.delta.scoreDelta} poin
                </div>

                <div className="flex items-center gap-2">
                  <span className="rounded-[6px] border border-[#3A3C4A] px-2 py-0.5 text-[14px] font-bold text-white">
                    {compareData.delta.fromGrade}
                  </span>
                  <ArrowRight className="h-4 w-4 text-[#B9FF66]" aria-hidden="true" />
                  <span className="rounded-[6px] bg-[#B9FF66] px-2 py-0.5 text-[14px] font-bold text-[#191A23]">
                    {compareData.delta.toGrade}
                  </span>
                </div>

                <p className="text-[13.5px] font-semibold text-white">
                  Grade {compareData.delta.fromGrade} ke Grade {compareData.delta.toGrade}
                </p>

                <div className="h-px w-full bg-[#2A2B36]" />

                <div>
                  <p className="text-[32px] font-bold leading-none text-[#B9FF66]">
                    {compareData.delta.resolvedCount} / {compareData.delta.totalBeforeWarnings}
                  </p>
                  <p className="mt-1 text-[11.5px] text-[#9A9CA8]">celah prioritas teratasi</p>
                </div>

                <div className="flex gap-1">
                  {Array.from({ length: 5 }).map((_, idx) => {
                    const ratio =
                      compareData.delta.totalBeforeWarnings > 0
                        ? compareData.delta.resolvedCount / compareData.delta.totalBeforeWarnings
                        : 1;
                    const filled = (idx + 1) / 5 <= ratio + 0.05;
                    return (
                      <span
                        key={idx}
                        className={`h-2 w-7 rounded-[2px] ${
                          filled ? 'bg-[#B9FF66]' : 'bg-[#2A2B36]'
                        }`}
                      />
                    );
                  })}
                </div>

                <p className="font-mono text-[10.5px] text-[#9A9CA8]">
                  Peringatan {compareData.delta.warningDelta}, Lulus {compareData.delta.passDelta}
                </p>
              </div>

              {/* RIGHT CARD: SCAN AFTER (RE-SCAN) */}
              <div className="overflow-hidden rounded-[20px] border-2 border-[#191A23] bg-white shadow-[6px_6px_0px_0px_#191A23] xl:col-span-5">
                <div className="flex items-center justify-between bg-[#B9FF66] px-5 py-2.5 text-[#191A23]">
                  <span className="text-[12px] font-bold">
                    Scan #{compareData.after.scanNumber} (re-scan)
                  </span>
                  <span className="font-mono text-[11px] font-semibold">
                    {formatShortDate(compareData.after.completedAt)}
                  </span>
                </div>

                <div className="space-y-4 p-5">
                  <div className="flex flex-wrap items-center gap-4">
                    <LightGauge score={compareData.after.securityScore} accent="#191A23" />
                    <div className="space-y-2.5">
                      <div className="flex items-center gap-2.5">
                        <span className="flex h-12 w-12 items-center justify-center rounded-[12px] border-2 border-[#191A23] bg-[#B9FF66] text-[26px] font-bold text-[#191A23]">
                          {compareData.after.securityGrade}
                        </span>
                        <span className="text-[18px] font-bold text-[#191A23]">
                          Grade {compareData.after.securityGrade}
                        </span>
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        <StatusBadge status="PERINGATAN" count={compareData.after.warningCount} />
                        <StatusBadge status="INFO" count={compareData.after.infoCount} />
                        <StatusBadge status="LULUS" count={compareData.after.passCount} />
                      </div>
                    </div>
                  </div>

                  <ul className="space-y-2 pt-1">
                    {compareData.matrix
                      .filter((r) => r.beforeStatus === 'PERINGATAN')
                      .slice(0, 6)
                      .map((row) => (
                        <li key={row.ruleCode} className="flex items-center gap-2.5 text-[12.5px]">
                          <span
                            className={`flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-[6px] border-[1.5px] border-[#191A23] font-bold ${
                              row.resolved
                                ? 'bg-[#B9FF66] text-[#191A23]'
                                : 'bg-white text-[#191A23]'
                            }`}
                          >
                            {row.resolved ? (
                              <Check className="h-3 w-3 stroke-[3]" aria-hidden="true" />
                            ) : (
                              '!'
                            )}
                          </span>
                          <span className="rounded-[4px] bg-[#191A23] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#B9FF66]">
                            {owaspShort(row.owaspCategory)}
                          </span>
                          <span className="min-w-0 flex-1 truncate text-[#191A23]">
                            {row.afterDetail || row.checkTitle}
                          </span>
                          <span className="shrink-0 font-mono text-[11px] font-bold text-[#191A23]">
                            {row.afterPenalty > 0 ? `−${row.afterPenalty}` : '0'}
                          </span>
                        </li>
                      ))}
                  </ul>
                </div>
              </div>
            </section>

            {/* === MATRIKS VERIFIKASI OWASP, LAMPIRAN SIDANG (Figma 06) === */}
            <Card className="overflow-hidden p-0">
              <div className="flex flex-wrap items-center justify-between gap-2 bg-[#191A23] px-5 py-3 text-white">
                <h2 id="owasp-matrix-caption" className="text-[14px] font-bold">
                  Matriks Verifikasi OWASP, Lampiran Sidang
                </h2>
                <p className="font-mono text-[11px] text-[#B9FF66]">
                  Skor = max(0, 100 − ΣW), W: critical 25, high 15, medium 7, info/lulus 0
                </p>
              </div>

              <div
                tabIndex={0}
                role="region"
                aria-labelledby="owasp-matrix-caption"
                className="overflow-x-auto"
              >
                <table className="w-full min-w-[780px] border-collapse text-left">
                  <thead>
                    <tr className="border-b border-[#D9DAE0] bg-[#F6F6F8] text-[12px] font-medium text-[#5C5E6B]">
                      <th scope="col" className="px-5 py-2.5">Rule ID</th>
                      <th scope="col" className="px-3 py-2.5">OWASP</th>
                      <th scope="col" className="px-3 py-2.5">Pemeriksaan</th>
                      <th scope="col" className="px-3 py-2.5">
                        Scan #{compareData.before.scanNumber}
                      </th>
                      <th scope="col" className="px-3 py-2.5">
                        Scan #{compareData.after.scanNumber}
                      </th>
                      <th scope="col" className="px-5 py-2.5">Bukti re-scan</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#D9DAE0] text-[12.5px]">
                    {compareData.matrix.map((row) => (
                      <tr
                        key={row.ruleCode}
                        className={row.resolved ? 'bg-[#B9FF66]/18' : 'bg-white'}
                      >
                        <th
                          scope="row"
                          className="px-5 py-2.5 font-mono text-[11px] font-semibold text-[#191A23]"
                        >
                          {row.ruleCode}
                        </th>
                        <td className="px-3 py-2.5">
                          <span className="rounded-[4px] bg-[#191A23] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#B9FF66]">
                            {owaspShort(row.owaspCategory)}
                          </span>
                        </td>
                        <td className="px-3 py-2.5 text-[#191A23]">{row.checkTitle}</td>
                        <td className="px-3 py-2.5">
                          <StatusBadge status={row.beforeStatus} />
                        </td>
                        <td className="px-3 py-2.5">
                          <StatusBadge status={row.afterStatus} />
                        </td>
                        <td className="px-5 py-2.5 font-mono text-[11px] text-[#191A23]">
                          {row.resolved ? '✓ ' : ''}
                          {(row.afterEvidence || row.afterDetail || '-').slice(0, 110)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 border-t-[1.5px] border-[#191A23] bg-[#F6F6F8] px-5 py-2.5 font-mono text-[11px]">
                <span className="font-bold text-[#191A23]">
                  Scan #{compareData.before.scanNumber}: {compareData.before.formulaText} , Scan #
                  {compareData.after.scanNumber}: {compareData.after.formulaText} , Δ ={' '}
                  {compareData.delta.scoreDelta >= 0 ? '+' : ''}
                  {compareData.delta.scoreDelta}
                </span>
                <span className="text-[#5C5E6B]">
                  Ditandatangani: vibesec-server, scoreCalculator.js
                </span>
              </div>
            </Card>
          </>
        )}
      </div>
    </AppShell>
  );
}
