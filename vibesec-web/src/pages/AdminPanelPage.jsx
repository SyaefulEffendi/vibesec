import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Database,
  Download,
  RotateCcw,
  ShieldAlert,
  Users,
  Zap,
} from 'lucide-react';
import {
  Bar,
  BarChart,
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

function formatShortWib(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '-';
  return new Intl.DateTimeFormat('id-ID', {
    timeZone: 'Asia/Jakarta',
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).format(d);
}

function classificationBadge(cls) {
  if (cls === 'TP' || cls === 'TN') {
    return 'bg-[#B9FF66] text-[#191A23] border-[#191A23]';
  }
  if (cls === 'FP' || cls === 'FN') {
    return 'bg-[#FE6B6B] text-[#191A23] border-[#191A23]';
  }
  return 'bg-[#F6F6F8] text-[#5C5E6B] border-[#D9DAE0]';
}

/**
 * Figma 19 — Panel Admin, Monitoring Sistem, Evaluasi Akurasi TA (Precision/Recall/F1) & Ekspor CSV
 */
export default function AdminPanelPage() {
  const [activeTab, setActiveTab] = useState('accuracy'); // 'accuracy' | 'monitoring' | 'users'
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [overview, setOverview] = useState(null);
  const [accuracy, setAccuracy] = useState(null);
  const [selectedScanId, setSelectedScanId] = useState('');
  const [loadingAccuracy, setLoadingAccuracy] = useState(false);

  const [exportingType, setExportingType] = useState('');
  const [resettingUserId, setResettingUserId] = useState('');
  const [actionMessage, setActionMessage] = useState('');

  const loadInitial = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [ovRes, accRes] = await Promise.all([
        apiClient.get('/admin/overview'),
        apiClient.get('/admin/accuracy'),
      ]);
      setOverview(ovRes.data?.data || null);
      const accData = accRes.data?.data || null;
      setAccuracy(accData);
      if (accData?.selectedScan?.id) {
        setSelectedScanId(accData.selectedScan.id);
      }
    } catch (err) {
      setError(err?.response?.data?.message || 'Gagal memuat Panel Admin.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadInitial();
  }, [loadInitial]);

  async function handleSelectAccuracyScan(nextScanId) {
    setSelectedScanId(nextScanId);
    setLoadingAccuracy(true);
    try {
      const res = await apiClient.get(`/admin/accuracy?scanId=${encodeURIComponent(nextScanId)}`);
      setAccuracy(res.data?.data || null);
    } finally {
      setLoadingAccuracy(false);
    }
  }

  async function handleExportCsv(type) {
    setExportingType(type);
    setActionMessage('');
    try {
      const qs = new URLSearchParams({ type });
      if (type === 'accuracy' && selectedScanId) {
        qs.set('scanId', selectedScanId);
      }
      const response = await apiClient.get(`/admin/export-csv?${qs.toString()}`, {
        responseType: 'blob',
      });
      const blob = new Blob([response.data], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `vibesec-${type}-${new Date().toISOString().slice(0, 10)}.csv`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      setActionMessage(`Berkas CSV (${type}) berhasil diunduh.`);
    } catch {
      setActionMessage('Gagal mengekspor CSV.');
    } finally {
      setExportingType('');
    }
  }

  async function handleResetQuota(userId, email) {
    setResettingUserId(userId);
    setActionMessage('');
    try {
      const res = await apiClient.post(`/admin/users/${userId}/reset-quota`);
      setActionMessage(res.data?.message || `Kuota harian ${email} direset.`);
      const ovRes = await apiClient.get('/admin/overview');
      setOverview(ovRes.data?.data || null);
    } finally {
      setResettingUserId('');
    }
  }

  if (loading) {
    return (
      <AppShell>
        <div className="flex min-h-[360px] items-center justify-center">
          <div className="rounded-[16px] border-2 border-[#191A23] bg-white px-6 py-4 font-mono text-[13px] font-semibold shadow-[4px_4px_0px_0px_#191A23]">
            Memuat metrik Panel Admin &amp; evaluasi akurasi...
          </div>
        </div>
      </AppShell>
    );
  }

  if (error || !overview) {
    return (
      <AppShell>
        <Card className="mx-auto max-w-lg space-y-4 p-7 text-center">
          <ShieldAlert className="mx-auto h-10 w-10 text-[#FE6B6B]" aria-hidden="true" />
          <h1 className="text-[22px] font-bold text-[#191A23]">Panel Admin tidak dapat diakses</h1>
          <p className="text-[13.5px] text-[#5C5E6B]">{error}</p>
        </Card>
      </AppShell>
    );
  }

  const { kpis, owaspDistribution, users, recentScans } = overview;
  const metrics = accuracy?.metrics || {
    tp: 0,
    fp: 0,
    fn: 0,
    tn: 0,
    precision: 0,
    recall: 0,
    f1Score: 0,
  };

  return (
    <AppShell>
      <div className="space-y-6">
        {/* === HEADER === */}
        <header className="flex flex-wrap items-end justify-between gap-4">
          <div className="space-y-1.5">
            <span className="inline-flex items-center gap-1.5 rounded-[6px] border-[1.5px] border-[#191A23] bg-[#B9FF66] px-2.5 py-1 font-mono text-[11px] font-bold text-[#191A23]">
              <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
              <span>ADMIN PENELITI · EVALUASI TA</span>
            </span>
            <h1 className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23] sm:text-[32px]">
              Panel Admin &amp; Uji Akurasi DAST
            </h1>
            <p className="text-[13.5px] text-[#5C5E6B]">
              Monitoring pengguna, kuota WIB ({kpis.todayWib}), efisiensi cache VibeSec Agent,
              matriks Precision / Recall / F1-Score, dan ekspor CSV Bab 4.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={exportingType === 'scans'}
              onClick={() => handleExportCsv('scans')}
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              <span>CSV Sesi Scan</span>
            </Button>
            <Button
              type="button"
              variant="primary"
              size="sm"
              disabled={exportingType === 'accuracy'}
              onClick={() => handleExportCsv('accuracy')}
            >
              <Download className="h-4 w-4 text-[#B9FF66]" aria-hidden="true" />
              <span>Ekspor CSV Akurasi Bab 4</span>
            </Button>
          </div>
        </header>

        {actionMessage && (
          <div
            role="status"
            aria-live="polite"
            className="flex items-center gap-2 rounded-[12px] border-2 border-[#191A23] bg-[#B9FF66]/45 px-4 py-2.5 text-[13px] font-semibold text-[#191A23]"
          >
            <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{actionMessage}</span>
          </div>
        )}

        {/* === 4 KPI CARDS === */}
        <section aria-label="Ringkasan statistik sistem" className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <Card shadow="md" className="p-5">
            <p className="text-[12px] font-medium text-[#5C5E6B]">Pengguna &amp; proyek</p>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-[34px] font-bold leading-none text-[#191A23]">
                {kpis.totalUsers}
              </span>
              <span className="text-[12.5px] text-[#5C5E6B]">
                akun · {kpis.totalProjects} proyek
              </span>
            </div>
          </Card>

          <Card variant="dark" shadow="none" className="p-5">
            <p className="text-[12px] font-medium text-[#9A9CA8]">Total audit &amp; durasi rata-rata</p>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-[34px] font-bold leading-none text-[#B9FF66]">
                {kpis.completedScans}
              </span>
              <span className="font-mono text-[12px] text-[#D9DAE0]">
                selesai · {kpis.avgDurationSeconds || 0} dtk/scan
              </span>
            </div>
          </Card>

          <Card variant="signal" shadow="md" className="p-5">
            <p className="text-[12px] font-semibold text-[#191A23]">Efisiensi Cache VibeSec Agent</p>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-[34px] font-bold leading-none text-[#191A23]">
                {kpis.cacheHitRatePercent}%
              </span>
              <span className="font-mono text-[11.5px] font-semibold text-[#191A23]">
                {kpis.totalGeminiCalls} batch · {kpis.remediationCacheEntries} entri
              </span>
            </div>
          </Card>

          <Card shadow="md" className="p-5">
            <p className="text-[12px] font-medium text-[#5C5E6B]">Skor rata-rata &amp; prompt AI</p>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-[34px] font-bold leading-none text-[#191A23]">
                {kpis.avgScore}
              </span>
              <span className="text-[12.5px] text-[#5C5E6B]">
                /100 · {kpis.totalPromptsCopied}× disalin
              </span>
            </div>
          </Card>
        </section>

        {/* === TAB NAVIGATION === */}
        <div className="flex flex-wrap gap-2" role="tablist" aria-label="Menu Panel Admin">
          {[
            { id: 'accuracy', label: 'Evaluasi Akurasi (Precision / Recall / F1)', icon: Activity },
            { id: 'monitoring', label: 'Monitoring Scan & VibeSec Agent', icon: Zap },
            { id: 'users', label: `Pengguna & Kuota (${users.length})`, icon: Users },
          ].map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-2 rounded-[12px] border-2 border-[#191A23] px-4 py-2.5 text-[13px] font-bold cursor-pointer transition-colors ${
                  active
                    ? 'bg-[#191A23] text-[#B9FF66] shadow-[3px_3px_0px_0px_#B9FF66]'
                    : 'bg-white text-[#191A23] hover:bg-[#F6F6F8]'
                }`}
              >
                <Icon className="h-4 w-4" aria-hidden="true" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        {/* === TAB 1: EVALUASI AKURASI PRECISION / RECALL / F1-SCORE === */}
        {activeTab === 'accuracy' && (
          <div className="space-y-5">
            {/* Scan Picker + Confusion Matrix Banner */}
            <Card variant="dark" shadow="none" className="space-y-5 p-6">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <p className="font-mono text-[11px] font-bold text-[#B9FF66]">
                    BENCHMARK GROUND TRUTH ({accuracy?.groundTruthCount || 10} SKENARIO VULNERABLE-TEST-APP)
                  </p>
                  <h2 className="mt-1 text-[20px] font-bold text-white">
                    Evaluasi Akurasi Deteksi Black-Box DAST
                  </h2>
                </div>

                {accuracy?.availableScans?.length > 0 && (
                  <label className="flex items-center gap-2 text-[12.5px] text-[#D9DAE0]">
                    <span>Pilih sesi scan:</span>
                    <select
                      value={selectedScanId}
                      onChange={(e) => handleSelectAccuracyScan(e.target.value)}
                      className="rounded-[10px] border border-[#3A3C4A] bg-[#2A2B36] px-3 py-2 font-mono text-[12px] text-white"
                    >
                      {accuracy.availableScans.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.projectName} · Scan #{s.scanNumber}{' '}
                          {s.scanMode === 'HYBRID_DAST_SAST' ? '[HYBRID] ' : ''}({s.sessionToken}) —
                          Skor {s.securityScore} ({s.securityGrade})
                        </option>
                      ))}
                    </select>
                  </label>
                )}
              </div>

              <div className="grid gap-4 md:grid-cols-3">
                <div className="rounded-[14px] border border-[#2F313E] bg-[#22232E] p-4">
                  <p className="font-mono text-[11px] text-[#9A9CA8]">PRECISION = TP / (TP + FP)</p>
                  <p className="mt-1.5 text-[34px] font-bold text-[#B9FF66]">
                    {metrics.precision}%
                  </p>
                </div>
                <div className="rounded-[14px] border border-[#2F313E] bg-[#22232E] p-4">
                  <p className="font-mono text-[11px] text-[#9A9CA8]">RECALL = TP / (TP + FN)</p>
                  <p className="mt-1.5 text-[34px] font-bold text-[#B9FF66]">{metrics.recall}%</p>
                </div>
                <div className="rounded-[14px] border border-[#B9FF66] bg-[#22232E] p-4">
                  <p className="font-mono text-[11px] text-[#B9FF66]">
                    F1-SCORE = 2·P·R / (P + R)
                  </p>
                  <p className="mt-1.5 text-[34px] font-bold text-white">{metrics.f1Score}%</p>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 font-mono text-[12px] text-[#D9DAE0]">
                <div className="flex flex-wrap gap-2">
                  <span className="rounded-[6px] bg-[#B9FF66] px-2.5 py-1 font-bold text-[#191A23]">
                    TP: {metrics.tp}
                  </span>
                  <span className="rounded-[6px] bg-[#FE6B6B] px-2.5 py-1 font-bold text-[#191A23]">
                    FP: {metrics.fp}
                  </span>
                  <span className="rounded-[6px] bg-[#2A2B36] px-2.5 py-1 font-bold text-[#FE6B6B]">
                    FN: {metrics.fn}
                  </span>
                  <span className="rounded-[6px] bg-[#2A2B36] px-2.5 py-1 font-bold text-white">
                    TN: {metrics.tn}
                  </span>
                  {accuracy?.sastSummary?.total > 0 && (
                    <span className="rounded-[6px] bg-[#6C5CE7] px-2.5 py-1 font-bold text-white">
                      LOCAL SAST: {accuracy.sastSummary.warnings} Peringatan ·{' '}
                      {accuracy.sastSummary.passes} Lulus
                    </span>
                  )}
                </div>

                {!accuracy?.evaluated && (
                  <span className="text-[#9A9CA8]">
                    Belum ada sesi scan COMPLETED — jalankan 1 audit pada vulnerable-test-app
                    (:3000) untuk menghitung matriks secara otomatis.
                  </span>
                )}
              </div>
            </Card>

            {/* Confusion Matrix Table */}
            <Card className="overflow-hidden p-0">
              <div className="flex items-center justify-between bg-[#191A23] px-5 py-3 text-white">
                <h3 id="accuracy-table-caption" className="text-[14px] font-bold">
                  Matriks Ground Truth vs Deteksi VibeSec
                </h3>
                <span className="font-mono text-[11px] text-[#B9FF66]">
                  {loadingAccuracy
                    ? 'Menghitung ulang...'
                    : accuracy?.selectedScan
                      ? `${accuracy.selectedScan.sessionToken} · ${accuracy.selectedScan.projectName}`
                      : 'Menunggu data scan'}
                </span>
              </div>

              <div
                tabIndex={0}
                role="region"
                aria-labelledby="accuracy-table-caption"
                className="overflow-x-auto"
              >
                <table className="w-full min-w-[780px] border-collapse text-left text-[12.5px]">
                  <thead>
                    <tr className="border-b border-[#D9DAE0] bg-[#F6F6F8] text-[11.5px] font-semibold text-[#5C5E6B]">
                      <th scope="col" className="px-4 py-3">Rule Code</th>
                      <th scope="col" className="px-3 py-3">OWASP</th>
                      <th scope="col" className="px-3 py-3">Skenario Uji</th>
                      <th scope="col" className="px-3 py-3">Ground Truth</th>
                      <th scope="col" className="px-3 py-3">Terdeteksi</th>
                      <th scope="col" className="px-3 py-3">Klasifikasi</th>
                      <th scope="col" className="px-4 py-3">Bukti</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#ECECF0]">
                    {(accuracy?.rows || []).map((row) => (
                      <tr key={`${row.ruleCode}-${row.classification}`}>
                        <th
                          scope="row"
                          className="px-4 py-2.5 font-mono text-[11px] font-semibold text-[#191A23]"
                        >
                          {row.ruleCode}
                        </th>
                        <td className="px-3 py-2.5">
                          <span className="rounded-[4px] bg-[#191A23] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#B9FF66]">
                            {String(row.owaspCategory || '').slice(0, 3)}
                          </span>
                        </td>
                        <td className="px-3 py-2.5 text-[#191A23]">{row.scenarioTitle}</td>
                        <td className="px-3 py-2.5">
                          <StatusBadge status={row.expectedWarning ? 'PERINGATAN' : 'LULUS'} />
                        </td>
                        <td className="px-3 py-2.5">
                          {row.detectedStatus && row.detectedStatus !== 'TIDAK_TERDETEKSI' ? (
                            <StatusBadge status={row.detectedStatus} />
                          ) : (
                            <span className="font-mono text-[11px] text-[#9A9CA8]">–</span>
                          )}
                        </td>
                        <td className="px-3 py-2.5">
                          <span
                            className={`inline-block rounded-[6px] border-[1.5px] px-2.5 py-0.5 font-mono text-[11px] font-bold ${classificationBadge(
                              row.classification
                            )}`}
                          >
                            {row.classification}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[11px] text-[#5C5E6B]">
                          {String(row.evidence || '-').slice(0, 90)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          </div>
        )}

        {/* === TAB 2: MONITORING SCAN & GEMINI === */}
        {activeTab === 'monitoring' && (
          <div className="space-y-5">
            <div className="grid gap-5 xl:grid-cols-12">
              <Card className="p-5 xl:col-span-7">
                <h2 className="text-[16px] font-bold text-[#191A23]">
                  Distribusi Temuan Peringatan per Kategori OWASP
                </h2>
                <div className="mt-4 h-[220px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={owaspDistribution} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#E5E6EC" />
                      <XAxis
                        dataKey="shortCode"
                        tick={{ fill: '#191A23', fontSize: 12, fontFamily: 'JetBrains Mono' }}
                      />
                      <YAxis
                        allowDecimals={false}
                        tick={{ fill: '#5C5E6B', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                      />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#191A23',
                          border: '2px solid #B9FF66',
                          borderRadius: '10px',
                          color: '#FFFFFF',
                          fontFamily: 'JetBrains Mono',
                          fontSize: '12px',
                        }}
                      />
                      <Bar dataKey="warnings" name="Peringatan" fill="#191A23" radius={[6, 6, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </Card>

              <Card variant="dark" shadow="none" className="flex flex-col justify-between gap-4 p-5 xl:col-span-5">
                <div className="space-y-2">
                  <div className="flex items-center gap-2 text-[#B9FF66]">
                    <Database className="h-4 w-4" aria-hidden="true" />
                    <h2 className="text-[15px] font-bold">Status VibeSec Agent &amp; Cache</h2>
                  </div>
                  <p className="text-[12.5px] leading-relaxed text-[#9A9CA8]">
                    Pola Single-Batch + tabel <code className="font-mono text-white">remediation_caches</code>{' '}
                    menjaga respons AI tetap cepat dan hemat kuota.
                  </p>
                </div>

                <dl className="space-y-2.5 font-mono text-[12px]">
                  <div className="flex justify-between gap-2">
                    <dt className="text-[#9A9CA8]">Status AI Engine</dt>
                    <dd className="font-bold text-[#B9FF66]">
                      {kpis.geminiConfigured ? 'AKTIF ✓' : 'MODE STANDAR (LOKAL)'}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-[#9A9CA8]">Engine Remediasi</dt>
                    <dd className="text-right text-white">VibeSec Agent</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-[#9A9CA8]">Total Cache Hits</dt>
                    <dd className="text-white">{kpis.totalCacheHits}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-[#9A9CA8]">Total Batch Calls</dt>
                    <dd className="text-white">{kpis.totalGeminiCalls}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-[#9A9CA8]">Total Fallback Lokal</dt>
                    <dd className="text-white">{kpis.totalFallbacks}</dd>
                  </div>
                </dl>
              </Card>
            </div>

            <Card className="overflow-hidden p-0">
              <div className="flex items-center justify-between bg-[#191A23] px-5 py-3 text-white">
                <h3 id="admin-scans-caption" className="text-[14px] font-bold">
                  20 Sesi Pemindaian Terbaru (Lintas Pengguna)
                </h3>
                <span className="font-mono text-[11px] text-[#B9FF66]">
                  Aktif: {kpis.activeScans} · Gagal: {kpis.failedScans}
                </span>
              </div>

              <div
                tabIndex={0}
                role="region"
                aria-labelledby="admin-scans-caption"
                className="overflow-x-auto"
              >
                <table className="w-full min-w-[760px] border-collapse text-left text-[12.5px]">
                  <thead>
                    <tr className="border-b border-[#D9DAE0] bg-[#F6F6F8] text-[11.5px] font-semibold text-[#5C5E6B]">
                      <th scope="col" className="px-4 py-3">Proyek &amp; Token</th>
                      <th scope="col" className="px-3 py-3">Pengguna</th>
                      <th scope="col" className="px-3 py-3">Status</th>
                      <th scope="col" className="px-3 py-3">Skor</th>
                      <th scope="col" className="px-3 py-3">Durasi</th>
                      <th scope="col" className="px-3 py-3">AI Engine</th>
                      <th scope="col" className="px-4 py-3 text-right">Laporan</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#ECECF0]">
                    {recentScans.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="px-4 py-6 text-center text-[#5C5E6B]">
                          Belum ada sesi pemindaian tercatat.
                        </td>
                      </tr>
                    ) : (
                      recentScans.map((s) => (
                        <tr key={s.id}>
                          <th scope="row" className="px-4 py-2.5 font-normal">
                            <p className="font-bold text-[#191A23]">{s.projectName}</p>
                            <p className="font-mono text-[11px] text-[#5C5E6B]">
                              {s.sessionToken} · {s.targetUrl}
                            </p>
                          </th>
                          <td className="px-3 py-2.5 font-mono text-[11.5px] text-[#5C5E6B]">
                            {s.userEmail}
                          </td>
                          <td className="px-3 py-2.5 font-mono text-[11px] font-bold text-[#191A23]">
                            {s.status}
                          </td>
                          <td className="px-3 py-2.5 font-mono font-bold text-[#191A23]">
                            {s.status === 'COMPLETED'
                              ? `${s.securityScore} (${s.securityGrade})`
                              : '–'}
                          </td>
                          <td className="px-3 py-2.5 font-mono text-[11.5px] text-[#5C5E6B]">
                            {s.durationSeconds ? `${s.durationSeconds} dtk` : '–'}
                          </td>
                          <td className="px-3 py-2.5 font-mono text-[11px] text-[#5C5E6B]">
                            {s.llmSource === 'GEMINI'
                              ? 'VibeSec Agent'
                              : s.llmSource === 'CACHE'
                                ? 'VibeSec Cache'
                                : s.llmSource === 'FALLBACK'
                                  ? 'Standar'
                                  : '–'}
                          </td>
                          <td className="px-4 py-2.5 text-right">
                            <Link
                              to={s.status === 'COMPLETED' ? `/scans/${s.id}/report` : `/scan/${s.id}`}
                              className="inline-flex items-center gap-1 font-semibold text-[#191A23] hover:underline"
                            >
                              <span>Buka</span>
                              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                            </Link>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </Card>
          </div>
        )}

        {/* === TAB 3: PENGGUNA & KUOTA HARIAN WIB === */}
        {activeTab === 'users' && (
          <Card className="overflow-hidden p-0">
            <div className="flex flex-wrap items-center justify-between gap-2 bg-[#191A23] px-5 py-3 text-white">
              <h2 id="admin-users-caption" className="text-[14px] font-bold">
                Daftar Pengguna &amp; Monitoring Kuota Harian WIB
              </h2>
              <button
                type="button"
                disabled={exportingType === 'users'}
                onClick={() => handleExportCsv('users')}
                className="inline-flex items-center gap-1.5 rounded-[8px] bg-[#B9FF66] px-3 py-1 font-mono text-[11px] font-bold text-[#191A23] cursor-pointer"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>CSV Pengguna</span>
              </button>
            </div>

            <div
              tabIndex={0}
              role="region"
              aria-labelledby="admin-users-caption"
              className="overflow-x-auto"
            >
              <table className="w-full min-w-[740px] border-collapse text-left text-[12.5px]">
                <thead>
                  <tr className="border-b border-[#D9DAE0] bg-[#F6F6F8] text-[11.5px] font-semibold text-[#5C5E6B]">
                    <th scope="col" className="px-4 py-3">Pengguna</th>
                    <th scope="col" className="px-3 py-3">Role</th>
                    <th scope="col" className="px-3 py-3">Proyek / Audit</th>
                    <th scope="col" className="px-3 py-3">Kuota Hari Ini</th>
                    <th scope="col" className="px-3 py-3">Terdaftar</th>
                    <th scope="col" className="px-4 py-3 text-right">Aksi</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#ECECF0]">
                  {users.map((u) => (
                    <tr key={u.id}>
                      <th scope="row" className="px-4 py-3 font-normal">
                        <p className="font-bold text-[#191A23]">{u.fullName}</p>
                        <p className="font-mono text-[11px] text-[#5C5E6B]">{u.email}</p>
                      </th>
                      <td className="px-3 py-3">
                        <span
                          className={`inline-block rounded-[6px] border border-[#191A23] px-2 py-0.5 font-mono text-[10.5px] font-bold ${
                            u.role === 'ADMIN'
                              ? 'bg-[#191A23] text-[#B9FF66]'
                              : 'bg-white text-[#191A23]'
                          }`}
                        >
                          {u.role}
                        </span>
                      </td>
                      <td className="px-3 py-3 font-mono text-[12px] text-[#191A23]">
                        {u.projectsCount} proyek · {u.completedScansCount} selesai
                      </td>
                      <td className="px-3 py-3 font-mono text-[12px] text-[#191A23]">
                        {u.quota.unlimited
                          ? `Unlimited (${u.quota.used} hari ini)`
                          : `${u.quota.used} / ${u.quota.limit} terpakai`}
                      </td>
                      <td className="px-3 py-3 font-mono text-[11.5px] text-[#5C5E6B]">
                        {formatShortWib(u.createdAt)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        {!u.quota.unlimited && u.quota.used > 0 ? (
                          <button
                            type="button"
                            disabled={resettingUserId === u.id}
                            onClick={() => handleResetQuota(u.id, u.email)}
                            className="inline-flex items-center gap-1 rounded-[8px] border-[1.5px] border-[#191A23] bg-white px-2.5 py-1 text-[11.5px] font-bold text-[#191A23] hover:bg-[#B9FF66] cursor-pointer disabled:opacity-50"
                          >
                            <RotateCcw className="h-3 w-3" aria-hidden="true" />
                            <span>Reset Kuota</span>
                          </button>
                        ) : (
                          <span className="font-mono text-[11px] text-[#9A9CA8]">–</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        )}
      </div>
    </AppShell>
  );
}
