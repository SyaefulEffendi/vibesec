import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowRight, Check, History, Plus } from 'lucide-react';
import { AppShell } from '../components/layout/AppShell';
import { ScanSetupForm } from '../components/scanner/ScanSetupForm';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { StatusBadge } from '../components/ui/StatusBadge';
import { useAuth } from '../context/AuthContext';
import { apiClient } from '../services/apiClient';

const OWASP_PREVIEW = [
  { code: 'A01', label: 'Broken Access', desc: 'Halaman privat yang bisa dibuka tanpa login, CORS terbuka' },
  { code: 'A02', label: 'Misconfiguration', desc: 'Header keamanan, file .env dan .git yang terbuka, mode debug' },
  { code: 'A03', label: 'Supply Chain', desc: 'Dependensi rentan CVE, versi */latest, skrip instalasi, & lockfile' },
  { code: 'A04', label: 'Crypto & Secrets', desc: 'API key / secret tertanam di kode, JS browser, atau query URL' },
  { code: 'A05', label: 'Injection', desc: 'Form atau kode yang rentan XSS, SQL injection, atau eval()' },
  { code: 'A07', label: 'Authentication', desc: 'Cookie sesi tanpa HttpOnly/SameSite, login tanpa rate limit' },
  { code: 'A08', label: 'Data Integrity', desc: 'CDN tanpa SRI integrity=, deserialisasi tidak aman, & JWT alg none' },
  { code: 'A09', label: 'Logging & Alerting', desc: 'Kebocoran password/token di console.log/logger & audit gagal login' },
];

function formatDateId(dateInput = new Date()) {
  return new Intl.DateTimeFormat('id-ID', {
    timeZone: 'Asia/Jakarta',
    weekday: 'long',
    day: 'numeric',
    month: 'short',
    year: 'numeric',
  }).format(new Date(dateInput));
}

function formatShortTimestamp(dateInput) {
  if (!dateInput) return '-';
  return new Intl.DateTimeFormat('id-ID', {
    timeZone: 'Asia/Jakarta',
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).format(new Date(dateInput));
}

function gradeBadgeColor(grade) {
  if (grade === 'A' || grade === 'B') return 'bg-[#B9FF66] text-[#191A23]';
  if (grade === 'C' || grade === 'D') return 'bg-white text-[#191A23]';
  return 'bg-[#191A23] text-white';
}

export default function DashboardPage() {
  const { user, activeScanSession, refreshMe } = useAuth();
  const navigate = useNavigate();

  const [loading, setLoading] = useState(true);
  const [projects, setProjects] = useState([]);
  const [recentAudits, setRecentAudits] = useState([]);
  const [stats, setStats] = useState({
    totalAudits: 0,
    totalProjects: 0,
    averageScore: 0,
    averageGrade: '-',
    openWarnings: 0,
    openCriticalCount: 0,
    resolvedIssues: 0,
  });

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const [{ data }] = await Promise.all([apiClient.get('/projects'), refreshMe()]);
        if (active && data?.success && data?.data) {
          setProjects(data.data.projects || []);
          setRecentAudits(data.data.recentAudits || []);
          setStats(data.data.stats || stats);
        }
      } catch {
        // Tetap tampilkan UI kosong jika fetch gagal sementara
      } finally {
        if (active) setLoading(false);
      }
    }
    load();
    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const firstName = String(user?.fullName || 'Pengguna').trim().split(/\s+/)[0];
  const isEmptyUser = !loading && projects.length === 0 && !activeScanSession;

  return (
    <AppShell totalAudits={stats.totalAudits}>
      {loading ? (
        <div className="flex min-h-[360px] items-center justify-center">
          <div className="rounded-[16px] border-2 border-[#191A23] bg-white px-6 py-4 font-mono text-[13px] font-semibold shadow-[4px_4px_0px_0px_#191A23]">
            Memuat data dashboard VibeSec...
          </div>
        </div>
      ) : isEmptyUser ? (
        /* === FIGMA 12 — Dashboard kosong (user baru) === */
        <div className="space-y-6">
          <header className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <h1 className="text-[30px] font-bold leading-tight tracking-[-0.02em] text-[#191A23] sm:text-[34px]">
                Selamat datang, {firstName}.
              </h1>
              <p className="mt-1 text-[14px] text-[#5C5E6B]">
                Akunmu sudah aktif. Belum ada proyek yang diaudit.
              </p>
            </div>
            <span className="inline-flex items-center gap-2 rounded-full border border-[#D9DAE0] bg-white px-3.5 py-2 text-[12px] text-[#5C5E6B]">
              <span className="h-2 w-2 rounded-full bg-[#9A9CA8]" aria-hidden="true" />
              <span>Local agent belum pernah terhubung</span>
            </span>
          </header>

          <div className="grid gap-6 lg:grid-cols-12">
            {/* Left Onboarding 3-Step Card */}
            <Card className="p-7 lg:col-span-8">
              <h2 className="text-[22px] font-bold tracking-[-0.015em] text-[#191A23]">
                Audit pertamamu butuh tiga hal
              </h2>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-[#5C5E6B]">
                Tidak perlu upload kode atau memilih folder. VibeSec menguji aplikasimu dari luar,
                persis seperti pengunjung.
              </p>

              <ol className="mt-6 divide-y divide-[#ECECF0]">
                <li className="flex items-start gap-4 py-4">
                  <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border-[1.5px] border-[#191A23] bg-[#B9FF66]">
                    <Check className="h-4 w-4 stroke-[3] text-[#191A23]" aria-hidden="true" />
                  </span>
                  <div>
                    <p className="text-[14.5px] font-bold text-[#191A23]">Akun aktif</p>
                    <p className="text-[13px] text-[#5C5E6B]">
                      Email <span className="font-mono text-[#191A23]">{user?.email}</span>{' '}
                      terverifikasi.
                    </p>
                  </div>
                </li>

                <li className="flex items-start gap-4 py-4">
                  <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border-[1.5px] border-[#191A23] bg-white font-mono text-[13px] font-bold text-[#191A23]">
                    2
                  </span>
                  <div className="space-y-2">
                    <p className="text-[14.5px] font-bold text-[#191A23]">
                      Nyalakan aplikasimu di localhost
                    </p>
                    <p className="text-[13px] text-[#5C5E6B]">
                      Jalankan perintah start seperti biasa. Catat port-nya.
                    </p>
                    <code className="inline-block rounded-[8px] bg-[#191A23] px-3 py-1.5 font-mono text-[12px] text-[#B9FF66]">
                      npm run dev
                    </code>
                  </div>
                </li>

                <li className="flex items-start gap-4 py-4">
                  <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border-[1.5px] border-[#191A23] bg-white font-mono text-[13px] font-bold text-[#191A23]">
                    3
                  </span>
                  <div className="space-y-2">
                    <p className="text-[14.5px] font-bold text-[#191A23]">Pasang local agent</p>
                    <p className="text-[13px] text-[#5C5E6B]">
                      Agent membuka Chromium di laptopmu dan mengirim hasil ke dashboard ini.
                    </p>
                    <code className="inline-block rounded-[8px] bg-[#191A23] px-3 py-1.5 font-mono text-[12px] text-[#B9FF66]">
                      npx -y vibesec-agent@latest
                    </code>
                  </div>
                </li>
              </ol>

              <div className="mt-5 flex flex-wrap items-center gap-4">
                <Button
                  type="button"
                  variant="primary"
                  onClick={() => navigate('/scan/new')}
                >
                  <Plus className="h-4 w-4 text-[#B9FF66]" aria-hidden="true" />
                  <span>Buat audit pertama</span>
                </Button>
                <button
                  type="button"
                  onClick={() =>
                    navigate('/scan/new', {
                      state: {
                        presetName: 'TugasKu — Vulnerable Test App',
                        presetHostPort: 'localhost:3000',
                      },
                    })
                  }
                  className="text-left text-[12.5px] text-[#5C5E6B] hover:text-[#191A23] hover:underline cursor-pointer"
                >
                  Belum punya aplikasi? Coba dulu dengan{' '}
                  <strong className="font-mono text-[#191A23]">vulnerable-test-app</strong>.
                </button>
              </div>
            </Card>

            {/* Right Dark Card: Yang akan diperiksa */}
            <Card variant="dark" shadow="none" className="p-6 lg:col-span-4">
              <h2 className="text-[18px] font-bold text-white">Yang akan diperiksa</h2>
              <ul className="mt-5 space-y-4">
                {OWASP_PREVIEW.map((item) => (
                  <li key={item.code} className="space-y-1.5">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[12px] font-bold text-[#B9FF66]">
                        {item.code}
                      </span>
                      <span className="rounded-[6px] bg-white px-2 py-0.5 text-[11.5px] font-bold text-[#191A23]">
                        {item.label}
                      </span>
                    </div>
                    <p className="text-[12px] leading-relaxed text-[#9A9CA8]">{item.desc}</p>
                  </li>
                ))}
              </ul>
            </Card>
          </div>

          {/* Bottom dashed placeholder */}
          <div className="flex min-h-[168px] flex-col items-center justify-center rounded-[20px] border-2 border-dashed border-[#B8BAC6] px-6 py-10 text-center">
            <History className="h-6 w-6 text-[#9A9CA8]" aria-hidden="true" />
            <p className="mt-3 text-[15px] font-bold text-[#191A23]">
              Riwayat audit muncul di sini
            </p>
            <p className="mt-1 max-w-md text-[13px] text-[#5C5E6B]">
              Setelah scan pertama selesai, kamu bisa melihat skor, temuan, dan grafik perbandingan
              per proyek.
            </p>
          </div>
        </div>
      ) : (
        /* === FIGMA 03 — Web Dashboard & Quick Scan Setup === */
        <div className="space-y-6">
          <header className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <h1 className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23] sm:text-[32px]">
                Halo, {firstName}. Mau audit apa hari ini?
              </h1>
              <p className="mt-1 text-[13px] text-[#5C5E6B]">
                {formatDateId()} · Hybrid DAST &amp; Local SAST berbasis OWASP Top 10:2025
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <span className="inline-flex items-center gap-2 rounded-full border-[1.5px] border-[#191A23] bg-white px-3.5 py-2 font-mono text-[11.5px] font-medium text-[#191A23]">
                <span
                  className={`h-2 w-2 rounded-full ${
                    activeScanSession ? 'bg-[#B9FF66] ring-1 ring-[#191A23]' : 'bg-[#9A9CA8]'
                  }`}
                />
                <span>
                  {activeScanSession
                    ? `sesi aktif ${activeScanSession.session_token}`
                    : 'vibesec-agent v2.1.0 siap'}
                </span>
              </span>
              <Button type="button" variant="primary" size="sm" onClick={() => navigate('/scan/new')}>
                <span>Audit Baru</span>
                <span className="font-bold text-[#B9FF66]" aria-hidden="true">↗</span>
              </Button>
            </div>
          </header>

          {/* 4 KPI Cards (Figma 03) */}
          <section aria-label="Ringkasan metrik audit" className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Card shadow="md" className="p-5">
              <p className="text-[12px] font-medium text-[#5C5E6B]">Total audit</p>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-[36px] font-bold leading-none">{stats.totalAudits}</span>
                <span className="text-[13px] text-[#5C5E6B]">{stats.totalProjects} proyek</span>
              </div>
            </Card>

            <Card variant="dark" shadow="none" className="p-5">
              <p className="text-[12px] font-medium text-[#9A9CA8]">Skor rata-rata</p>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-[36px] font-bold leading-none text-[#B9FF66]">
                  {stats.totalAudits > 0 ? stats.averageScore : '–'}
                </span>
                <span className="text-[13px] text-[#9A9CA8]">
                  {stats.totalAudits > 0 ? `grade ${stats.averageGrade}` : 'belum ada scan'}
                </span>
              </div>
            </Card>

            <Card shadow="md" className="p-5">
              <p className="text-[12px] font-medium text-[#5C5E6B]">Celah terbuka</p>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-[36px] font-bold leading-none">{stats.openWarnings}</span>
                <span className="text-[13px] text-[#5C5E6B]">
                  {stats.openCriticalCount} kritis
                </span>
              </div>
            </Card>

            <Card variant="signal" shadow="md" className="p-5">
              <p className="text-[12px] font-medium text-[#191A23]">Celah teratasi</p>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-[36px] font-bold leading-none text-[#191A23]">
                  {stats.resolvedIssues}
                </span>
                <span className="text-[13px] font-medium text-[#191A23]">lewat Re-Scan</span>
              </div>
            </Card>
          </section>

          {/* Main 2-column content: Quick Scan Setup + Riwayat Audit */}
          <div className="grid gap-6 xl:grid-cols-12">
            <div className="xl:col-span-7">
              <ScanSetupForm latestCompletedScanId={recentAudits[0]?.id || null} />
            </div>

            <div className="space-y-4 xl:col-span-5">
              <div className="flex items-center justify-between">
                <h2 className="text-[18px] font-bold text-[#191A23]">Riwayat Audit</h2>
                <Link
                  to="/history"
                  className="inline-flex items-center gap-1 text-[12.5px] font-semibold text-[#191A23] hover:underline"
                >
                  <span>Lihat semua</span>
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Link>
              </div>

              {recentAudits.length === 0 ? (
                <Card shadow="md" className="p-5 text-[13px] text-[#5C5E6B]">
                  Belum ada sesi audit yang selesai (`COMPLETED`). Jalankan local agent pada
                  proyekmu untuk melihat laporan di sini.
                </Card>
              ) : (
                <div className="space-y-3.5">
                  {recentAudits.slice(0, 3).map((audit) => (
                    <Link
                      key={audit.id}
                      to={`/scan/${audit.id}`}
                      className="block rounded-[18px] border-2 border-[#191A23] bg-white p-4 shadow-[4px_4px_0px_0px_#191A23] transition-transform hover:-translate-x-[1px] hover:-translate-y-[1px]"
                    >
                      <div className="flex items-center gap-4">
                        <div
                          className={`flex h-14 w-14 shrink-0 flex-col items-center justify-center rounded-[12px] border-2 border-[#191A23] ${gradeBadgeColor(
                            audit.security_grade
                          )}`}
                        >
                          <span className="text-[22px] font-bold leading-none">
                            {audit.security_grade}
                          </span>
                          <span className="mt-0.5 font-mono text-[10px] font-semibold">
                            {audit.security_score}%
                          </span>
                        </div>

                        <div className="min-w-0 flex-1 space-y-1.5">
                          <div className="flex items-center justify-between gap-2">
                            <p className="truncate text-[14.5px] font-bold text-[#191A23]">
                              {audit.projectName}
                            </p>
                            <ArrowRight className="h-4 w-4 shrink-0 text-[#191A23]" aria-hidden="true" />
                          </div>
                          <p className="truncate font-mono text-[11px] text-[#5C5E6B]">
                            {audit.targetUrl}
                            {audit.backendPort ? ` → :${audit.backendPort}` : ''}
                          </p>
                          <div className="flex flex-wrap gap-1.5">
                            <StatusBadge status="PERINGATAN" count={audit.warning_count} />
                            <StatusBadge status="INFO" count={audit.info_count} />
                            <StatusBadge status="LULUS" count={audit.pass_count} />
                          </div>
                          <p className="font-mono text-[10.5px] text-[#9A9CA8]">
                            Scan #{audit.scan_number}, {formatShortTimestamp(audit.completed_at || audit.started_at)}
                          </p>
                        </div>
                      </div>
                    </Link>
                  ))}
                </div>
              )}

              {/* Dark Tips Card (Figma 03) */}
              <Card variant="dark" shadow="none" className="p-5">
                <p className="font-mono text-[11.5px] font-bold text-[#B9FF66]">Tips</p>
                <p className="mt-1.5 text-[13px] leading-relaxed text-[#D9DAE0]">
                  Setelah menempel prompt perbaikan ke AI agent, jalankan <strong>Re-Scan</strong>{' '}
                  di proyek yang sama untuk melihat grafik <strong>Before vs After</strong>.
                </p>
              </Card>
            </div>
          </div>
        </div>
      )}
    </AppShell>
  );
}
