import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  ArrowUpRight,
  BarChart3,
  History,
  Plus,
  Search,
  Trash2,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { AppShell } from '../components/layout/AppShell';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { StatusBadge } from '../components/ui/StatusBadge';
import { apiClient } from '../services/apiClient';

function formatWibDate(iso) {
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

function gradeBadgeClasses(grade) {
  if (grade === 'A' || grade === 'B') return 'bg-[#B9FF66] text-[#191A23]';
  if (grade === 'C' || grade === 'D') return 'bg-white text-[#191A23]';
  return 'bg-[#191A23] text-white';
}

function extractHostPort(urlStr) {
  try {
    return new URL(urlStr).host;
  } catch {
    return 'localhost:3000';
  }
}

/**
 * Figma 17 — Riwayat Audit Proyek
 * Menampilkan seluruh proyek, grafik tren kenaikan skor (Recharts), tabel riwayat sesi scan,
 * serta hapus proyek dengan konfirmasi native <dialog>.
 */
export default function ProjectHistoryPage() {
  const navigate = useNavigate();
  const deleteDialogRef = useRef(null);

  const [loading, setLoading] = useState(true);
  const [projects, setProjects] = useState([]);
  const [selectedProjectId, setSelectedProjectId] = useState(null);
  const [selectedDetail, setSelectedDetail] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  const [searchQuery, setSearchQuery] = useState('');
  const [deleteCandidate, setDeleteCandidate] = useState(null);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    let mounted = true;
    async function loadProjects() {
      try {
        const { data } = await apiClient.get('/projects');
        if (!mounted) return;
        const list = data?.data?.projects || [];
        setProjects(list);
        if (list.length > 0) {
          setSelectedProjectId((prev) => prev || list[0].id);
        }
      } finally {
        if (mounted) setLoading(false);
      }
    }
    loadProjects();
    return () => {
      mounted = false;
    };
  }, []);

  useEffect(() => {
    if (!selectedProjectId) {
      setSelectedDetail(null);
      return undefined;
    }
    let mounted = true;
    async function loadDetail() {
      setLoadingDetail(true);
      try {
        const { data } = await apiClient.get(`/projects/${selectedProjectId}`);
        if (mounted) setSelectedDetail(data?.data?.project || null);
      } finally {
        if (mounted) setLoadingDetail(false);
      }
    }
    loadDetail();
    return () => {
      mounted = false;
    };
  }, [selectedProjectId]);

  const filteredProjects = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return projects;
    return projects.filter(
      (p) =>
        p.projectName.toLowerCase().includes(q) ||
        p.targetUrl.toLowerCase().includes(q)
    );
  }, [projects, searchQuery]);

  const chartData = useMemo(() => {
    const sessions = (selectedDetail?.scanSessions || [])
      .filter((s) => s.status === 'COMPLETED')
      .slice()
      .reverse();
    return sessions.map((s) => ({
      name: `Scan #${s.scan_number}`,
      score: s.security_score,
      warnings: s.warning_count,
      grade: s.security_grade,
    }));
  }, [selectedDetail]);

  function openDeleteConfirm(proj) {
    setDeleteCandidate(proj);
    deleteDialogRef.current?.showModal();
  }

  async function handleConfirmDelete() {
    if (!deleteCandidate) return;
    setDeleting(true);
    try {
      await apiClient.delete(`/projects/${deleteCandidate.id}`);
      const nextList = projects.filter((p) => p.id !== deleteCandidate.id);
      setProjects(nextList);
      if (selectedProjectId === deleteCandidate.id) {
        setSelectedProjectId(nextList[0]?.id || null);
      }
      deleteDialogRef.current?.close();
      setDeleteCandidate(null);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <AppShell>
      <div className="space-y-6">
        <header className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1 className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23] sm:text-[32px]">
              Riwayat Audit Proyek
            </h1>
            <p className="mt-1 text-[13.5px] text-[#5C5E6B]">
              Pantau perkembangan skor keamanan setiap proyek lokal dan bandingkan hasil sebelum vs
              sesudah perbaikan.
            </p>
          </div>

          <Button type="button" variant="primary" size="sm" onClick={() => navigate('/scan/new')}>
            <Plus className="h-4 w-4 text-[#B9FF66]" aria-hidden="true" />
            <span>Audit DAST Baru</span>
          </Button>
        </header>

        {loading ? (
          <div className="flex min-h-[280px] items-center justify-center">
            <div className="rounded-[16px] border-2 border-[#191A23] bg-white px-6 py-4 font-mono text-[13px] font-semibold shadow-[4px_4px_0px_0px_#191A23]">
              Memuat riwayat proyek...
            </div>
          </div>
        ) : projects.length === 0 ? (
          <Card className="mx-auto max-w-xl space-y-4 p-8 text-center">
            <History className="mx-auto h-10 w-10 text-[#9A9CA8]" aria-hidden="true" />
            <h2 className="text-[20px] font-bold text-[#191A23]">Belum ada riwayat proyek</h2>
            <p className="text-[13.5px] text-[#5C5E6B]">
              Mulai audit DAST pertamamu di localhost untuk mencatat skor, temuan OWASP Top 10, dan
              tren perbaikannya.
            </p>
            <Button type="button" variant="primary" onClick={() => navigate('/scan/new')}>
              <span>Mulai Audit Pertama</span>
              <ArrowUpRight className="h-4 w-4 text-[#B9FF66]" aria-hidden="true" />
            </Button>
          </Card>
        ) : (
          <div className="grid items-start gap-6 xl:grid-cols-12">
            {/* Left Sidebar List of Projects */}
            <div className="space-y-3 xl:col-span-4">
              <div className="relative">
                <Search
                  className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-[#5C5E6B]"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Cari nama proyek atau URL..."
                  aria-label="Cari nama proyek atau URL"
                  className="w-full rounded-[12px] border-2 border-[#191A23] bg-white py-2.5 pr-3.5 pl-10 text-[13.5px] text-[#191A23] placeholder:text-[#9A9CA8]"
                />
              </div>

              <div className="space-y-2.5">
                {filteredProjects.map((proj) => {
                  const active = proj.id === selectedProjectId;
                  const latest = proj.latestScan;
                  return (
                    <button
                      key={proj.id}
                      type="button"
                      onClick={() => setSelectedProjectId(proj.id)}
                      className={`block w-full rounded-[16px] bg-white p-4 text-left transition-all cursor-pointer ${
                        active
                          ? 'border-[2.5px] border-[#191A23] shadow-[5px_5px_0px_0px_#B9FF66]'
                          : 'border-[1.5px] border-[#D9DAE0] hover:border-[#191A23]'
                      }`}
                    >
                      <div className="flex items-center gap-3.5">
                        <div
                          className={`flex h-12 w-12 shrink-0 flex-col items-center justify-center rounded-[10px] border-2 border-[#191A23] ${
                            latest
                              ? gradeBadgeClasses(latest.security_grade)
                              : 'bg-[#F6F6F8] text-[#5C5E6B]'
                          }`}
                        >
                          <span className="text-[19px] font-bold leading-none">
                            {latest ? latest.security_grade : '–'}
                          </span>
                          <span className="font-mono text-[9.5px] font-semibold">
                            {latest ? `${latest.security_score}%` : '0%'}
                          </span>
                        </div>

                        <div className="min-w-0 flex-1">
                          <p className="truncate text-[14.5px] font-bold text-[#191A23]">
                            {proj.projectName}
                          </p>
                          <p className="truncate font-mono text-[11px] text-[#5C5E6B]">
                            {proj.targetUrl}
                            {proj.backendPort ? ` → :${proj.backendPort}` : ''}
                          </p>
                          <p className="mt-1 font-mono text-[10.5px] text-[#9A9CA8]">
                            {proj.completedScans} audit selesai · {proj.totalScans} total sesi
                          </p>
                        </div>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Right Detail Panel: Chart + Sessions Table */}
            <div className="space-y-5 xl:col-span-8">
              {loadingDetail || !selectedDetail ? (
                <Card shadow="md" className="p-8 text-center font-mono text-[13px] text-[#5C5E6B]">
                  Memuat riwayat sesi proyek...
                </Card>
              ) : (
                <>
                  {/* Selected Project Header Card */}
                  <Card className="p-6">
                    <div className="flex flex-wrap items-start justify-between gap-4">
                      <div>
                        <p className="font-mono text-[11.5px] text-[#5C5E6B]">
                          {selectedDetail.targetUrl}
                          {selectedDetail.backendPort
                            ? ` · Backend API :${selectedDetail.backendPort}`
                            : ''}
                        </p>
                        <h2 className="mt-1 text-[22px] font-bold text-[#191A23]">
                          {selectedDetail.projectName}
                        </h2>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {chartData.length >= 2 && (
                          <Button
                            type="button"
                            variant="signal"
                            size="sm"
                            onClick={() => navigate(`/before-after?project=${selectedDetail.id}`)}
                          >
                            <BarChart3 className="h-4 w-4" aria-hidden="true" />
                            <span>Before vs After</span>
                          </Button>
                        )}
                        <Button
                          type="button"
                          variant="primary"
                          size="sm"
                          onClick={() =>
                            navigate('/scan/new', {
                              state: {
                                presetName: selectedDetail.projectName,
                                presetHostPort: extractHostPort(selectedDetail.targetUrl),
                              },
                            })
                          }
                        >
                          <span>Re-Scan</span>
                          <ArrowUpRight className="h-4 w-4 text-[#B9FF66]" aria-hidden="true" />
                        </Button>
                        <button
                          type="button"
                          onClick={() => openDeleteConfirm(selectedDetail)}
                          aria-label={`Hapus proyek ${selectedDetail.projectName}`}
                          className="flex h-10 w-10 items-center justify-center rounded-[10px] border-2 border-[#191A23] bg-white text-[#191A23] hover:bg-[#FFF5F5] hover:text-[#FE6B6B] cursor-pointer"
                        >
                          <Trash2 className="h-4 w-4" aria-hidden="true" />
                        </button>
                      </div>
                    </div>

                    {/* Score Progression Chart (Recharts) */}
                    {chartData.length > 0 && (
                      <div className="mt-6 rounded-[14px] border-[1.5px] border-[#191A23] bg-[#191A23] p-4 text-white">
                        <div className="mb-3 flex items-center justify-between">
                          <p className="font-mono text-[11.5px] font-bold text-[#B9FF66]">
                            Tren Skor Keamanan ({chartData.length} audit selesai)
                          </p>
                          <span className="font-mono text-[11px] text-[#9A9CA8]">
                            Skala 0 – 100
                          </span>
                        </div>
                        <div className="h-[190px] w-full">
                          <ResponsiveContainer width="100%" height="100%">
                            <AreaChart data={chartData} margin={{ top: 8, right: 16, left: -18, bottom: 0 }}>
                              <CartesianGrid strokeDasharray="3 3" stroke="#2A2B36" />
                              <XAxis
                                dataKey="name"
                                stroke="#9A9CA8"
                                tick={{ fill: '#D9DAE0', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                              />
                              <YAxis
                                domain={[0, 100]}
                                stroke="#9A9CA8"
                                tick={{ fill: '#9A9CA8', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                              />
                              <Tooltip
                                contentStyle={{
                                  backgroundColor: '#191A23',
                                  border: '2px solid #B9FF66',
                                  borderRadius: '10px',
                                  fontFamily: 'JetBrains Mono',
                                  fontSize: '12px',
                                  color: '#FFFFFF',
                                }}
                                formatter={(val) => [`${val} / 100`, 'Skor']}
                              />
                              <Area
                                type="monotone"
                                dataKey="score"
                                stroke="#B9FF66"
                                strokeWidth={3}
                                fill="#B9FF66"
                                fillOpacity={0.2}
                              />
                            </AreaChart>
                          </ResponsiveContainer>
                        </div>
                      </div>
                    )}
                  </Card>

                  {/* Responsive Semantic Table of Scan Sessions */}
                  <Card className="overflow-hidden p-0">
                    <div className="flex items-center justify-between bg-[#191A23] px-5 py-3 text-white">
                      <h3 id="history-sessions-caption" className="text-[14px] font-bold">
                        Daftar Sesi Audit ({selectedDetail.scanSessions.length})
                      </h3>
                      <span className="font-mono text-[11px] text-[#B9FF66]">
                        Urutan terbaru
                      </span>
                    </div>

                    <div
                      tabIndex={0}
                      role="region"
                      aria-labelledby="history-sessions-caption"
                      className="overflow-x-auto"
                    >
                      <table className="w-full min-w-[640px] border-collapse text-left text-[13px]">
                        <thead>
                          <tr className="border-b border-[#D9DAE0] bg-[#F6F6F8] text-[11.5px] font-semibold text-[#5C5E6B]">
                            <th scope="col" className="px-4 py-3">Sesi</th>
                            <th scope="col" className="px-4 py-3">Status</th>
                            <th scope="col" className="px-4 py-3">Skor &amp; Grade</th>
                            <th scope="col" className="px-4 py-3">Temuan</th>
                            <th scope="col" className="px-4 py-3">Waktu WIB</th>
                            <th scope="col" className="px-4 py-3 text-right">Aksi</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#ECECF0]">
                          {selectedDetail.scanSessions.map((s) => {
                            const isCompleted = s.status === 'COMPLETED';
                            const dest = isCompleted ? `/scans/${s.id}/report` : `/scan/${s.id}`;
                            return (
                              <tr key={s.id} className="hover:bg-[#F6F6F8]/70">
                                <th scope="row" className="px-4 py-3 font-normal">
                                  <p className="font-bold text-[#191A23]">Scan #{s.scan_number}</p>
                                  <p className="font-mono text-[11px] text-[#5C5E6B]">
                                    {s.session_token}
                                  </p>
                                </th>
                                <td className="px-4 py-3">
                                  <span className="inline-block rounded-[6px] border border-[#191A23] bg-white px-2 py-0.5 font-mono text-[10.5px] font-bold text-[#191A23]">
                                    {s.status}
                                  </span>
                                </td>
                                <td className="px-4 py-3">
                                  {isCompleted ? (
                                    <div className="inline-flex items-center gap-2">
                                      <span
                                        className={`inline-flex h-7 w-7 items-center justify-center rounded-[6px] border border-[#191A23] text-[13px] font-bold ${gradeBadgeClasses(
                                          s.security_grade
                                        )}`}
                                      >
                                        {s.security_grade}
                                      </span>
                                      <span className="font-mono font-bold text-[#191A23]">
                                        {s.security_score}/100
                                      </span>
                                    </div>
                                  ) : (
                                    <span className="font-mono text-[11.5px] text-[#9A9CA8]">–</span>
                                  )}
                                </td>
                                <td className="px-4 py-3">
                                  {isCompleted ? (
                                    <div className="flex flex-wrap gap-1">
                                      <StatusBadge status="PERINGATAN" count={s.warning_count} />
                                      <StatusBadge status="LULUS" count={s.pass_count} />
                                    </div>
                                  ) : (
                                    <span className="text-[12px] text-[#9A9CA8]">Belum selesai</span>
                                  )}
                                </td>
                                <td className="px-4 py-3 font-mono text-[11.5px] text-[#5C5E6B]">
                                  {formatWibDate(s.completed_at || s.started_at)}
                                </td>
                                <td className="px-4 py-3 text-right">
                                  <Link
                                    to={dest}
                                    className="inline-flex items-center gap-1 rounded-[8px] border-[1.5px] border-[#191A23] bg-white px-3 py-1.5 text-[12px] font-bold text-[#191A23] hover:bg-[#B9FF66]"
                                  >
                                    <span>{isCompleted ? 'Laporan' : 'Buka'}</span>
                                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                                  </Link>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </Card>
                </>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Native <dialog> Delete Project Confirmation (Modern Web Guidance) */}
      <dialog
        ref={deleteDialogRef}
        closedby="any"
        aria-labelledby="delete-project-dialog-title"
        onClose={() => {
          if (deleteDialogRef.current) deleteDialogRef.current.returnValue = '';
          setDeleteCandidate(null);
        }}
        className="m-auto w-[min(92vw,440px)] rounded-[20px] border-2 border-[#191A23] bg-white p-6 text-[#191A23] shadow-[6px_6px_0px_0px_#191A23]"
      >
        <h1 id="delete-project-dialog-title" className="text-[19px] font-bold">
          Hapus proyek ini?
        </h1>
        <p className="mt-2 text-[13.5px] leading-relaxed text-[#5C5E6B]">
          Proyek <strong className="text-[#191A23]">{deleteCandidate?.projectName}</strong> beserta
          seluruh riwayat sesi audit dan temuannya akan dihapus permanen.
        </p>
        <div className="mt-6 flex justify-end gap-2.5">
          <button
            type="button"
            autoFocus
            onClick={() => deleteDialogRef.current?.close()}
            className="rounded-[10px] border-2 border-[#191A23] bg-white px-4 py-2 text-[13px] font-semibold text-[#191A23] hover:bg-[#F6F6F8] cursor-pointer"
          >
            Batal
          </button>
          <button
            type="button"
            disabled={deleting}
            onClick={handleConfirmDelete}
            className="rounded-[10px] border-2 border-[#191A23] bg-[#FE6B6B] px-4 py-2 text-[13px] font-bold text-[#191A23] hover:brightness-95 cursor-pointer disabled:opacity-60"
          >
            {deleting ? 'Menghapus...' : 'Hapus Permanen'}
          </button>
        </div>
      </dialog>
    </AppShell>
  );
}
