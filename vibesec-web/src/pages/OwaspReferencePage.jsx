import { Link } from 'react-router-dom';
import { ArrowUpRight, BookOpen, ShieldCheck } from 'lucide-react';
import { AppShell } from '../components/layout/AppShell';
import { Card } from '../components/ui/Card';
import { OwaspTag } from '../components/ui/OwaspTag';

const OWASP_2025_GUIDE_ITEMS = [
  {
    category: 'A01_BROKEN_ACCESS_CONTROL',
    name: 'Broken Access Control (termasuk SSRF)',
    status: 'AKTIF',
    mode: 'Hybrid · DAST + SAST',
    summary:
      'Terjadi ketika pengguna tanpa login atau tanpa hak akses yang sah tetap dapat membuka halaman privat, memanggil API internal, atau memanfaatkan kebijakan CORS terbuka.',
    checks: [
      {
        rule: 'OWASP_A01_AUTH_BYPASS',
        severity: 'HIGH (−15)',
        how: 'Playwright membuka halaman & API privat setelah login memakai jendela Incognito tanpa cookie/Authorization (dilengkapi filter anti-SPA Soft-200).',
      },
      {
        rule: 'OWASP_A01_CORS_MISCONFIG · SAST_A01_CORS_WILDCARD',
        severity: 'HIGH (−15)',
        how: 'Mengirim header Origin asing pada runtime sekaligus memindai konfigurasi Access-Control-Allow-Origin + credentials: true di kode backend.',
      },
    ],
    fixTip:
      'Pasang middleware verifikasi sesi/JWT pada seluruh route backend privat, tolak akses tanpa sesi dengan 401/403, dan batasi CORS hanya pada whitelist origin resmi.',
  },
  {
    category: 'A02_SECURITY_MISCONFIGURATION',
    name: 'Security Misconfiguration',
    status: 'AKTIF',
    mode: 'Hybrid · DAST + SAST',
    summary:
      'Kesalahan konfigurasi server seperti absennya HTTP Security Headers, file sensitif (.env/.git/backup.sql) dapat diunduh langsung, directory listing terbuka, atau mode debug produksi aktif (sebelumnya A05:2021).',
    checks: [
      {
        rule: 'OWASP_A05_SECURITY_HEADERS',
        severity: 'MEDIUM (−7)',
        how: 'Memeriksa 4 header utama (Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy) pada seluruh origin frontend & backend lokal.',
      },
      {
        rule: 'OWASP_A05_SENSITIVE_FILE_EXPOSED · SAST_A05_DEBUG_MISCONFIG',
        severity: 'CRITICAL (−25) / MEDIUM (−7)',
        how: 'Probing aktif /.env, /.env.local, /.git/config, /backup.sql, /phpinfo.php, /swagger.json (anti-SPA Soft-200) serta deteksi APP_DEBUG=true pada file .env lokal.',
      },
    ],
    fixTip:
      'Aktifkan Helmet & CSP ketat di server/Nginx, batasi static file serving hanya pada folder publik (dist/public), dan pastikan mode debug nonaktif di produksi.',
  },
  {
    category: 'A03_SOFTWARE_SUPPLY_CHAIN_FAILURES',
    name: 'Software Supply Chain Failures',
    status: 'AKTIF',
    mode: 'Local SAST · Zero-Upload',
    summary:
      'Risiko keamanan pada rantai pasok dependensi proyek seperti versi mengambang (* / latest), dependensi dengan CVE kritis, skrip lifecycle instalasi berbahaya, atau absennya file lock (package-lock.json / composer.lock).',
    checks: [
      {
        rule: 'SAST_A03_VULNERABLE_DEPENDENCY · SAST_A03_SUSPICIOUS_LIFECYCLE_SCRIPT',
        severity: 'HIGH (−15) / CRITICAL (−25)',
        how: 'Memindai package.json, composer.json, dan requirements.txt terhadap daftar CVE kritis (seperti Next.js CVE-2025-29927, lodash, axios, jsonwebtoken, express) serta skrip preinstall/postinstall berbahaya.',
      },
      {
        rule: 'SAST_A03_UNPINNED_DEPENDENCY · SAST_A03_MISSING_LOCKFILE',
        severity: 'MEDIUM (−7)',
        how: 'Mendeteksi deklarasi versi wildcard (*, latest, >=, dev-master, HTTP) dan memverifikasi keberadaan package-lock.json / yarn.lock / pnpm-lock.yaml / composer.lock secara lokal.',
      },
    ],
    fixTip:
      'Kunci versi dependensi dengan semver stabil + lockfile resmi (package-lock.json / composer.lock), upgrade library yang terdampak CVE, dan hindari skrip instalasi yang mengunduh payload jarak jauh.',
  },
  {
    category: 'A04_CRYPTOGRAPHIC_FAILURES',
    name: 'Cryptographic Failures',
    status: 'AKTIF',
    mode: 'Hybrid · DAST + SAST',
    summary:
      'Terjadi ketika API Key, secret token, atau kredensial tertanam langsung (hardcoded) di kode sumber, terekspos di bundel JavaScript browser / Web Storage, atau dikirim lewat query string URL (sebelumnya A02:2021).',
    checks: [
      {
        rule: 'OWASP_A02_CLIENT_SECRET_LEAK · SAST_A02_HARDCODED_SECRET',
        severity: 'CRITICAL (−25)',
        how: 'Memindai bundel JS, localStorage/sessionStorage, dan kode sumber lokal dengan Regex prefix + Shannon Entropy H(X) > 4.5, lalu menyensor karakter tengah sebelum dikirim.',
      },
      {
        rule: 'OWASP_A02_SECRET_IN_URL · OWASP_A02_HSTS_MISSING',
        severity: 'HIGH (−15) / INFO (0)',
        how: 'Mendeteksi parameter sensitif (?token=, ?password=, ?api_key=) pada query URL GET serta mengecek kesiapan header Strict-Transport-Security (INFO di http://localhost).',
      },
    ],
    fixTip:
      'Simpan semua API Key dan JWT di sisi backend (.env + HttpOnly Cookie), hindari menyimpan token rahasia di localStorage, dan aktifkan HSTS saat deploy HTTPS.',
  },
  {
    category: 'A05_INJECTION',
    name: 'Injection (XSS, SQL/NoSQLi, & Code Execution)',
    status: 'AKTIF',
    mode: 'Hybrid · DAST + SAST',
    summary:
      'Terjadi ketika input pengguna dirender mentah ke HTML DOM (XSS), digabung langsung ke string kueri database (SQLi), atau diteruskan ke eval()/exec() tanpa validasi (sebelumnya A03:2021).',
    checks: [
      {
        rule: 'OWASP_A03_XSS_REFLECTED_DOM · SAST_A03_XSS_DANGEROUS_SINK',
        severity: 'HIGH (−15)',
        how: 'Menguji canary HTML inert tanpa JS ("><vibesec-xss-test data-id="1">) pada form & hash URL serta memindai dangerouslySetInnerHTML, innerHTML, v-html, dan Blade {!! !!}.',
      },
      {
        rule: 'OWASP_A03_SQLI_ERROR_BASED · SAST_A03_RAW_SQL_CONCAT · SAST_A03_CODE_EXEC_SINK',
        severity: 'CRITICAL (−25)',
        how: 'Menguji kebocoran error sintaks SQL/NoSQL pada respons runtime serta memindai concatenasi string SQL mentah dan pemanggilan eval()/exec() di kode lokal.',
      },
    ],
    fixTip:
      'Gunakan auto-escaping bawaan framework (JSX/textContent), pakai Parameterized Query atau ORM (Prisma/Eloquent), dan hindari eval() / exec() berbasis input dinamis.',
  },
  {
    category: 'A07_AUTH_FAILURES',
    name: 'Authentication Failures',
    status: 'AKTIF',
    mode: 'Hybrid · DAST + SAST',
    summary:
      'Kelemahan pada pengelolaan cookie sesi autentikasi, higienitas form kata sandi, atau absennya pembatasan percobaan masuk gagal (brute-force protection).',
    checks: [
      {
        rule: 'OWASP_A07_COOKIE_FLAGS · SAST_A07_INSECURE_COOKIE_CODE',
        severity: 'HIGH (−15)',
        how: 'Memeriksa header Set-Cookie runtime dan kode konfigurasi cookie backend untuk memastikan atribut HttpOnly dan SameSite (Lax/Strict) aktif.',
      },
      {
        rule: 'OWASP_A07_LOGIN_RATE_LIMIT · OWASP_A07_COOKIE_SECURE_LOCAL',
        severity: 'HIGH (−15) / INFO (0)',
        how: 'Mengirim 7 percobaan login gagal terkontrol dengan akun sintetis untuk memverifikasi HTTP 429 / X-RateLimit-Limit, plus catatan INFO untuk flag Secure di http://localhost.',
      },
    ],
    fixTip:
      'Gunakan cookie sesi HttpOnly + SameSite=Lax (+ Secure di HTTPS) dan pasang rate limiter (express-rate-limit) pada seluruh endpoint login & OTP.',
  },
  {
    category: 'A08_DATA_INTEGRITY_FAILURES',
    name: 'Software or Data Integrity Failures',
    status: 'AKTIF',
    mode: 'Hybrid · DAST + SAST',
    summary:
      'Memuat skrip/stylesheet dari CDN eksternal tanpa Subresource Integrity (SRI integrity=...), memakai skrip eksternal HTTP biasa, deserialisasi objek tidak aman, atau mengizinkan JWT algorithm "none".',
    checks: [
      {
        rule: 'OWASP_A08_MISSING_SRI · OWASP_A08_INSECURE_REMOTE_SCRIPT · SAST_A08_MISSING_SRI',
        severity: 'MEDIUM (−7) / HIGH (−15)',
        how: 'Memeriksa seluruh tag <script> & <link rel="stylesheet"> eksternal di DOM runtime dan file HTML/template terhadap atribut integrity="sha256/384/512-..." (mengecualikan Google Fonts dinamis agar bebas false positive).',
      },
      {
        rule: 'SAST_A08_UNSAFE_DESERIALIZATION · SAST_A08_JWT_NONE_ALG · OWASP_A08_UNTRUSTED_SERIALIZED_DATA',
        severity: 'HIGH (−15) / CRITICAL (−25)',
        how: 'Mendeteksi PHP unserialize(), Python pickle.loads()/yaml.load(), Node node-serialize/vm.runInNewContext(), payload serialisasi mentah di cookie/storage, serta JWT algorithm "none".',
      },
    ],
    fixTip:
      'Tambahkan atribut integrity="sha384-..." & crossorigin="anonymous" pada aset CDN (atau bundel lokal), ganti fungsi deserialisasi objek dengan JSON/yaml.safe_load, dan larang JWT algorithm "none".',
  },
  {
    category: 'A09_LOGGING_ALERTING_FAILURES',
    name: 'Security Logging and Alerting Failures',
    status: 'AKTIF',
    mode: 'Hybrid · DAST + SAST',
    summary:
      'Kebocoran data sensitif (password, token, OTP, API key, Authorization) ke console.log/logger maupun output Console Browser saat runtime, serta ketiadaan pencatatan kegagalan autentikasi.',
    checks: [
      {
        rule: 'SAST_A09_SENSITIVE_LOG_EXPOSURE · OWASP_A09_BROWSER_CONSOLE_SECRET_LEAK',
        severity: 'MEDIUM (−7)',
        how: 'Memindai console.log/logger/error_log/print yang mencetak variabel password, OTP, token, atau req.body auth di kode lokal serta menyadap pesan console browser saat runtime.',
      },
      {
        rule: 'SAST_A09_MISSING_AUTH_FAILURE_LOGGING',
        severity: 'INFO (0)',
        how: 'Memeriksa apakah handler login backend yang mengembalikan HTTP 401 sudah mencatat peristiwa gagal login (audit trail tanpa mencetak password).',
      },
    ],
    fixTip:
      'Jangan pernah mencetak password, token sesi, atau OTP ke log/console; catat hanya ID peristiwa, alamat IP, dan status kegagalan login untuk mendeteksi serangan brute-force.',
  },
  {
    category: 'A10_EXCEPTIONAL_CONDITIONS',
    name: 'Mishandling of Exceptional Conditions',
    status: 'TAHAP_INTEGRASI',
    mode: 'Hybrid · DAST + SAST (Segera Aktif)',
    summary:
      'Penanganan error yang buruk sehingga membocorkan stack trace mentah, menyebabkan crash HTTP 500 beruntun, atau blok catch {} kosong yang membiarkan gagal-terbuka (fail-open).',
    checks: [
      {
        rule: 'OWASP_A05_VERBOSE_ERROR · SAST_A10_EMPTY_CATCH_FAIL_OPEN',
        severity: 'MEDIUM (−7)',
        how: 'Memantau kebocoran stack trace & crash 500 saat runtime (sudah aktif), serta akan diperluas dengan deteksi blok catch {} kosong dan fail-open auth di kode lokal.',
      },
    ],
    fixTip:
      'Pasang global error handler yang mengembalikan pesan generik ke klien, tangani setiap blok catch secara eksplisit (fail-closed), dan validasi seluruh input sebelum diproses.',
  },
];

/**
 * Halaman Referensi Resmi Standar OWASP Top 10:2025 (A01–A10)
 */
export default function OwaspReferencePage() {
  const activeCount = OWASP_2025_GUIDE_ITEMS.filter((i) => i.status === 'AKTIF').length;

  return (
    <AppShell>
      <div className="space-y-6">
        <header className="flex flex-wrap items-end justify-between gap-4">
          <div className="space-y-1.5">
            <span className="inline-flex items-center gap-1.5 rounded-[6px] border-[1.5px] border-[#191A23] bg-[#B9FF66] px-2.5 py-1 font-mono text-[11px] font-bold text-[#191A23]">
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>STANDAR OWASP TOP 10:2025 · HYBRID DAST &amp; LOCAL SAST</span>
            </span>
            <h1 className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23] sm:text-[32px]">
              Referensi Audit OWASP Top 10:2025
            </h1>
            <p className="max-w-3xl text-[13.5px] leading-relaxed text-[#5C5E6B]">
              VibeSec menggabungkan <strong>DAST (Black-Box Runtime)</strong> dan{' '}
              <strong>Local SAST (White-Box Zero-Upload)</strong> yang mengacu pada taksonomi resmi{' '}
              <strong>OWASP Top 10:2025</strong>. Saat ini <strong>{activeCount} kategori</strong>{' '}
              sudah aktif penuh, 1 kategori otomatis tambahan (A10) masuk tahap integrasi
              terakhir, dan A06 didokumentasikan sebagai panduan tinjauan desain manual.
            </p>
          </div>

          <Link
            to="/scan/new"
            className="inline-flex items-center gap-2 rounded-[12px] bg-[#191A23] px-5 py-3 text-[14px] font-semibold text-white shadow-[4px_4px_0px_0px_#B9FF66] hover:brightness-110"
          >
            <span>Mulai Audit Hybrid</span>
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

        {/* 9 Automatable OWASP Top 10:2025 Category Cards */}
        <div className="space-y-5">
          {OWASP_2025_GUIDE_ITEMS.map((item) => {
            const isActive = item.status === 'AKTIF';
            return (
              <Card key={item.category} className="space-y-4 p-6">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-3">
                    <OwaspTag category={item.category} />
                    <h2 className="text-[19px] font-bold text-[#191A23]">{item.name}</h2>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                    <span
                      className={`rounded-[6px] border-[1.5px] border-[#191A23] px-2 py-0.5 font-bold ${
                        isActive ? 'bg-[#B9FF66] text-[#191A23]' : 'bg-[#F6F6F8] text-[#5C5E6B]'
                      }`}
                    >
                      {isActive ? 'AKTIF' : 'TAHAP INTEGRASI'}
                    </span>
                    <span className="text-[#5C5E6B]">{item.mode}</span>
                  </div>
                </div>

                <p className="text-[13.5px] leading-relaxed text-[#5C5E6B]">{item.summary}</p>

                <div className="grid gap-3 md:grid-cols-2">
                  {item.checks.map((chk) => (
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
            );
          })}
        </div>

        {/* Catatan Edukatif Resmi A06:2025 — Insecure Design */}
        <Card className="space-y-3 border-2 border-dashed border-[#191A23] bg-[#F6F6F8] p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-3">
              <OwaspTag category="A06_INSECURE_DESIGN" />
              <h2 className="text-[18px] font-bold text-[#191A23]">
                Catatan Metodologi: A06:2025 — Insecure Design
              </h2>
            </div>
            <span className="inline-flex items-center gap-1.5 rounded-[6px] border-[1.5px] border-[#191A23] bg-white px-2.5 py-1 font-mono text-[11px] font-bold text-[#191A23]">
              <BookOpen className="h-3.5 w-3.5" aria-hidden="true" />
              <span>TINJAUAN ARSITEKTUR MANUAL</span>
            </span>
          </div>
          <p className="text-[13.5px] leading-relaxed text-[#191A23]">
            Berbeda dengan 9 kategori OWASP Top 10:2025 lainnya yang memiliki pola implementasi
            teknis terukur, <strong>A06:2025 (Insecure Design)</strong> mencakup cacat arsitektur,
            logika bisnis (<em>business logic flaw</em>), dan absennya kontrol desain sejak tahap
            perancangan (<em>threat modeling</em>). Bahkan pemindai industri seperti OWASP ZAP tidak
            dapat mengotomatisasi A06 secara deterministik karena memerlukan pemahaman konteks bisnis
            oleh pengembang/auditor.
          </p>
          <p className="text-[12.5px] leading-relaxed text-[#5C5E6B]">
            <strong>Rekomendasi praktik terbaik:</strong> lakukan <em>threat modeling</em> (STRIDE)
            sebelum menulis kode, batasi alur bisnis sensitif (mis. kuota transaksi, validasi harga di
            server, batas percobaan kupon/OTP), dan tinjau arsitektur otorisasi antar-peran secara
            berkala.
          </p>
        </Card>
      </div>
    </AppShell>
  );
}
