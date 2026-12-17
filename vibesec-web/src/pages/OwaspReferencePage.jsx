import { Link } from 'react-router-dom';
import { ArrowUpRight, ShieldCheck } from 'lucide-react';
import { AppShell } from '../components/layout/AppShell';
import { Card } from '../components/ui/Card';
import { OwaspTag } from '../components/ui/OwaspTag';

const OWASP_GUIDE_ITEMS = [
  {
    category: 'A01_BROKEN_ACCESS_CONTROL',
    name: 'Broken Access Control',
    summary:
      'Terjadi ketika pengguna tanpa login atau tanpa hak akses yang sah tetap dapat membuka halaman privat atau memanggil API internal.',
    dastChecks: [
      {
        rule: 'OWASP_A01_AUTH_BYPASS',
        severity: 'HIGH (−15)',
        how: 'Playwright membuka halaman & API privat setelah login memakai jendela Incognito tanpa cookie/Authorization (dilengkapi filter anti-SPA Soft-200). Pada mode Hybrid, Local SAST juga memindai konfigurasi CORS & kode backend secara lokal.',
      },
      {
        rule: 'OWASP_A01_CORS_MISCONFIG',
        severity: 'HIGH (−15)',
        how: 'Mengirim header Origin asing untuk memastikan backend tidak memantulkan origin sembarang atau menggabungkan Access-Control-Allow-Origin: * dengan credentials: true.',
      },
    ],
    fixTip:
      'Pasang middleware verifikasi sesi/JWT di seluruh route backend privat, tolak akses tanpa sesi dengan 401/403, dan batasi CORS hanya pada daftar whitelist origin resmi.',
  },
  {
    category: 'A02_CRYPTOGRAPHIC_FAILURES',
    name: 'Cryptographic Failures & Client Secret Exposure',
    summary:
      'Terjadi ketika API Key, secret token, atau kredensial terekspos di bundel JavaScript sisi browser, Web Storage, atau dikirim secara terbuka lewat query URL.',
    dastChecks: [
      {
        rule: 'OWASP_A02_CLIENT_SECRET_LEAK',
        severity: 'CRITICAL (−25)',
        how: 'Memindai bundel JS aplikasi dan localStorage/sessionStorage menggunakan Regex prefix + Contextual Shannon Entropy H(X) > 4.5, lalu menyensor karakter tengah sebelum dikirim.',
      },
      {
        rule: 'OWASP_A02_SECRET_IN_URL',
        severity: 'HIGH (−15)',
        how: 'Mendeteksi pengiriman parameter sensitif (?token=, ?password=, ?api_key=) pada query string URL GET.',
      },
      {
        rule: 'OWASP_A02_HSTS_MISSING',
        severity: 'INFO (0)',
        how: 'Mengecek header Strict-Transport-Security. Pada http://localhost selalu berstatus INFO (tidak memotong skor) sebagai pengingat sebelum deploy HTTPS.',
      },
    ],
    fixTip:
      'Simpan semua API Key eksternal di file .env sisi backend melalui endpoint proxy, kirim token melalui header Authorization/POST body, dan aktifkan HSTS saat deploy HTTPS.',
  },
  {
    category: 'A03_INJECTION',
    name: 'Injection (XSS & Error-Based SQL/NoSQLi)',
    summary:
      'Terjadi ketika input pengguna tidak di-escape saat dirender ke HTML DOM atau digabung langsung ke dalam kueri database tanpa parameterized query.',
    dastChecks: [
      {
        rule: 'OWASP_A03_XSS_REFLECTED_DOM',
        severity: 'HIGH (−15)',
        how: 'Mengirim canary HTML inert tanpa skrip eksekusi ("><vibesec-xss-test data-id="1">) pada form & location.hash lalu memeriksa apakah tag aktif ter-render di DOM.',
      },
      {
        rule: 'OWASP_A03_SQLI_ERROR_BASED',
        severity: 'CRITICAL (−25)',
        how: 'Mengirim karakter delimiter sintaks minimal pada endpoint pencarian dan memantau kebocoran pesan error mentah SQL/NoSQL di respons JSON maupun HTML.',
      },
    ],
    fixTip:
      'Hindari innerHTML / dangerouslySetInnerHTML untuk input pengguna, gunakan parameterized query atau ORM (seperti Prisma), dan sembunyikan pesan error mentah database dari klien.',
  },
  {
    category: 'A05_SECURITY_MISCONFIGURATION',
    name: 'Security Misconfiguration',
    summary:
      'Kesalahan konfigurasi server seperti absennya HTTP Security Headers, file .env/.git dapat diunduh langsung, directory listing terbuka, atau stack trace bocor.',
    dastChecks: [
      {
        rule: 'OWASP_A05_SECURITY_HEADERS',
        severity: 'MEDIUM (−7)',
        how: 'Memeriksa 4 header utama (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy) pada seluruh origin frontend & backend lokal.',
      },
      {
        rule: 'OWASP_A05_SENSITIVE_FILE_EXPOSED',
        severity: 'CRITICAL (−25)',
        how: 'Probing aktif /.env, /.env.local, /.git/config, /backup.sql, /phpinfo.php, /swagger.json dengan validasi tanda tangan isi agar tidak false-positive pada SPA fallback index.html.',
      },
      {
        rule: 'OWASP_A05_VERBOSE_ERROR',
        severity: 'MEDIUM (−7)',
        how: 'Mendeteksi kemunculan stack trace internal framework pada respons error HTTP 500.',
      },
    ],
    fixTip:
      'Aktifkan middleware Helmet di Express, batasi static file serving hanya pada folder aset publik (public/dist), dan pasang global error handler yang ramah pengguna.',
  },
  {
    category: 'A07_AUTH_FAILURES',
    name: 'Identification & Authentication Failures',
    summary:
      'Kelemahan pada pengelolaan cookie sesi login, form kata sandi, atau absennya pembatasan percobaan masuk (brute-force protection).',
    dastChecks: [
      {
        rule: 'OWASP_A07_COOKIE_FLAGS',
        severity: 'HIGH (−15)',
        how: 'Memeriksa header Set-Cookie sesi untuk memastikan atribut HttpOnly dan SameSite (Lax/Strict) aktif.',
      },
      {
        rule: 'OWASP_A07_COOKIE_SECURE_LOCAL',
        severity: 'INFO (0)',
        how: 'Mencatat absennya flag Secure di http://localhost sebagai INFO (tanpa penalti skor) agar siap diaktifkan saat HTTPS produksi.',
      },
      {
        rule: 'OWASP_A07_LOGIN_RATE_LIMIT',
        severity: 'HIGH (−15)',
        how: 'Mengirim 7 percobaan login gagal terkontrol dengan akun sintetis untuk memverifikasi respons HTTP 429 atau header X-RateLimit-Limit.',
      },
    ],
    fixTip:
      'Konfigurasikan cookie sesi dengan httpOnly: true, sameSite: "lax", secure: NODE_ENV === "production", serta pasang express-rate-limit pada endpoint login.',
  },
];

/**
 * Sesi 27 — Halaman Referensi 5 Kategori Runtime OWASP Top 10 (2021)
 */
export default function OwaspReferencePage() {
  return (
    <AppShell>
      <div className="space-y-6">
        <header className="flex flex-wrap items-end justify-between gap-4">
          <div className="space-y-1.5">
            <span className="inline-flex items-center gap-1.5 rounded-[6px] border-[1.5px] border-[#191A23] bg-[#B9FF66] px-2.5 py-1 font-mono text-[11px] font-bold text-[#191A23]">
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>STANDAR OWASP TOP 10 (2021) RUNTIME</span>
            </span>
            <h1 className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23] sm:text-[32px]">
              Referensi 5 Kategori Audit Pure DAST
            </h1>
            <p className="max-w-3xl text-[13.5px] leading-relaxed text-[#5C5E6B]">
              VibeSec menggunakan pendekatan <strong>Pure DAST (Black-Box Testing)</strong> tanpa
              membaca source code lokal, sehingga seluruh pemeriksaan difokuskan pada 5 kategori
              OWASP Top 10 yang dapat diverifikasi secara objektif pada perilaku runtime HTTP &amp;
              DOM browser.
            </p>
          </div>

          <Link
            to="/scan/new"
            className="inline-flex items-center gap-2 rounded-[12px] bg-[#191A23] px-5 py-3 text-[14px] font-semibold text-white shadow-[4px_4px_0px_0px_#B9FF66] hover:brightness-110"
          >
            <span>Mulai Audit DAST</span>
            <ArrowUpRight className="h-4 w-4 text-[#B9FF66]" aria-hidden="true" />
          </Link>
        </header>

        {/* Scoring Formula Banner */}
        <Card variant="dark" shadow="none" className="p-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <p className="font-mono text-[11px] font-bold text-[#B9FF66]">
                RUMUS SKOR &amp; DEDUPLIKASI PENALTI (scoreCalculator.js)
              </p>
              <p className="font-mono text-[15px] font-bold text-white">
                Skor = max(0, 100 − ΣW) · Deduplikasi per (rule_code, target_origin)
              </p>
            </div>
            <div className="flex flex-wrap gap-2 font-mono text-[11.5px]">
              <span className="rounded-[8px] bg-[#FE6B6B] px-2.5 py-1 font-bold text-[#191A23]">
                CRITICAL: −25
              </span>
              <span className="rounded-[8px] bg-[#2A2B36] px-2.5 py-1 font-bold text-white">
                HIGH: −15
              </span>
              <span className="rounded-[8px] bg-[#2A2B36] px-2.5 py-1 font-bold text-[#D9DAE0]">
                MEDIUM: −7
              </span>
              <span className="rounded-[8px] bg-[#B9FF66] px-2.5 py-1 font-bold text-[#191A23]">
                INFO / LULUS: 0
              </span>
            </div>
          </div>
        </Card>

        {/* 5 OWASP Category Cards */}
        <div className="space-y-5">
          {OWASP_GUIDE_ITEMS.map((item) => (
            <Card key={item.category} className="space-y-4 p-6">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-3">
                  <OwaspTag category={item.category} />
                  <h2 className="text-[19px] font-bold text-[#191A23]">{item.name}</h2>
                </div>
                <span className="font-mono text-[11px] text-[#5C5E6B]">
                  {item.dastChecks.length} aturan runtime
                </span>
              </div>

              <p className="text-[13.5px] leading-relaxed text-[#5C5E6B]">{item.summary}</p>

              <div className="grid gap-3 md:grid-cols-2">
                {item.dastChecks.map((chk) => (
                  <div
                    key={chk.rule}
                    className="rounded-[12px] border-[1.5px] border-[#D9DAE0] bg-[#F6F6F8] p-3.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <code className="font-mono text-[11.5px] font-bold text-[#191A23]">
                        {chk.rule}
                      </code>
                      <span className="rounded-[6px] border border-[#191A23] bg-white px-2 py-0.5 font-mono text-[10px] font-bold text-[#191A23]">
                        {chk.severity}
                      </span>
                    </div>
                    <p className="mt-1.5 text-[12.5px] leading-relaxed text-[#191A23]">
                      {chk.how}
                    </p>
                  </div>
                ))}
              </div>

              <div className="rounded-[12px] border-[1.5px] border-[#191A23] bg-[#B9FF66]/25 px-4 py-3 text-[12.5px] text-[#191A23]">
                <strong>Langkah perbaikan utama:</strong> {item.fixTip}
              </div>
            </Card>
          ))}
        </div>
      </div>
    </AppShell>
  );
}
