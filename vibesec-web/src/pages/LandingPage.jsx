import { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  Check,
  Copy,
  Globe,
  Menu,
  Pause,
  Radio,
  X,
  Zap,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { copyTextSafely } from '../components/report/AiPromptModal';

const NAV_LINKS = [
  { label: 'Fitur DAST', href: '#fitur-dast' },
  { label: 'Cara Kerja', href: '#cara-kerja' },
  { label: 'OWASP Top 10', href: '#owasp-top-10' },
  { label: 'Dokumentasi', href: '#dokumentasi' },
];

const TRUST_ITEMS = [
  'OWASP Top 10:2025',
  'Playwright Chromium Engine',
  'VibeSec Agent AI',
  '100% Localhost Ethical',
  'Socket.io Room Isolation',
];

const SAMPLE_AI_PROMPT =
  'Escape output di komponen RegisterForm.jsx: render username via textContent, bukan innerHTML. Tambahkan validasi regex ^[a-z0-9_]{3,20}$ di frontend dan backend.';

export default function LandingPage() {
  const { isAuthenticated } = useAuth();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [cliCopied, setCliCopied] = useState(false);
  const [promptCopied, setPromptCopied] = useState(false);
  const dashboardTarget = isAuthenticated ? '/dashboard' : '/login';

  async function handleCopy(text, setFlag) {
    const ok = await copyTextSafely(text);
    setFlag(ok);
    if (ok) {
      window.setTimeout(() => setFlag(false), 2000);
    }
  }

  return (
    <div className="min-h-screen bg-white text-[#191A23]">
      <a
        href="#hero-heading"
        className="visually-hidden fixed left-4 top-4 z-50 rounded-[8px] border-2 border-[#191A23] bg-[#B9FF66] px-4 py-2 font-semibold text-[#191A23]"
      >
        Lewati ke konten utama
      </a>

      {/* Navbar */}
      <header className="sticky top-0 z-40 bg-white/95 backdrop-blur-sm">
        <div className="mx-auto flex w-full max-w-[1240px] items-center justify-between px-6 py-6 xl:px-0 xl:py-7">
          <Link to="/" className="flex shrink-0 items-center" aria-label="VibeSec Beranda">
            <img
              src="/brand/logo-wordmark.png"
              alt="VibeSec"
              className="h-[42px] w-auto object-contain sm:h-[46px]"
            />
          </Link>

          <nav aria-label="Navigasi utama" className="hidden items-center gap-10 lg:flex">
            <ul className="flex items-center gap-10 text-[15px] font-medium text-[#191A23]">
              {NAV_LINKS.map((item) => (
                <li key={item.href}>
                  <a
                    href={item.href}
                    className="transition-colors hover:text-[#5C5E6B] underline-offset-4 hover:underline"
                  >
                    {item.label}
                  </a>
                </li>
              ))}
            </ul>
          </nav>

          <div className="hidden items-center gap-3 lg:flex">
            <Link
              to={dashboardTarget}
              className="inline-flex items-center gap-2.5 rounded-[12px] border-2 border-[#191A23] bg-white px-[22px] py-[13px] text-[15px] font-semibold leading-none text-[#191A23] transition-colors hover:bg-[#F6F6F8]"
            >
              <span>Buka Dashboard</span>
              <span className="font-bold" aria-hidden="true">↗</span>
            </Link>
          </div>

          <button
            type="button"
            onClick={() => setMobileMenuOpen((prev) => !prev)}
            aria-expanded={mobileMenuOpen}
            aria-controls="mobile-nav-panel"
            aria-label={mobileMenuOpen ? 'Tutup menu' : 'Buka menu'}
            className="inline-flex h-11 w-11 items-center justify-center rounded-[10px] border-2 border-[#191A23] bg-white text-[#191A23] lg:hidden"
          >
            {mobileMenuOpen ? <X className="h-5 w-5" aria-hidden="true" /> : <Menu className="h-5 w-5" aria-hidden="true" />}
          </button>
        </div>

        {mobileMenuOpen && (
          <nav
            id="mobile-nav-panel"
            aria-label="Navigasi seluler"
            className="border-y-2 border-[#191A23] bg-[#F6F6F8] px-6 py-5 lg:hidden"
          >
            <ul className="flex flex-col gap-3 text-[15px] font-medium text-[#191A23]">
              {NAV_LINKS.map((item) => (
                <li key={item.href}>
                  <a
                    href={item.href}
                    onClick={() => setMobileMenuOpen(false)}
                    className="block rounded-[8px] px-3 py-2 hover:bg-white"
                  >
                    {item.label}
                  </a>
                </li>
              ))}
            </ul>
            <div className="mt-4 flex flex-col gap-2.5 border-t border-[#D9DAE0] pt-4">
              <Link
                to={dashboardTarget}
                onClick={() => setMobileMenuOpen(false)}
                className="inline-flex items-center justify-center gap-2 rounded-[12px] border-2 border-[#191A23] bg-white px-5 py-3 text-[15px] font-semibold text-[#191A23]"
              >
                <span>Buka Dashboard</span>
                <span aria-hidden="true">↗</span>
              </Link>
              <Link
                to="/register"
                onClick={() => setMobileMenuOpen(false)}
                className="inline-flex items-center justify-center gap-2 rounded-[12px] bg-[#191A23] px-5 py-3 text-[15px] font-semibold text-white shadow-[4px_4px_0px_0px_#B9FF66]"
              >
                <span>Daftar Gratis via OTP</span>
                <span className="text-[#B9FF66]" aria-hidden="true">↗</span>
              </Link>
            </div>
          </nav>
        )}
      </header>

      <main>
        {/* Hero Section */}
        <section className="mx-auto flex w-full max-w-[1240px] flex-col items-center justify-between gap-12 px-6 pb-20 pt-8 xl:flex-row xl:items-center xl:gap-8 xl:px-0 xl:pb-24 xl:pt-9">
          {/* Left copy */}
          <div className="flex w-full max-w-[520px] flex-col items-start gap-7">
            <div className="inline-flex items-center gap-2 rounded-full border-[1.5px] border-[#191A23] bg-[#F6F6F8] px-3 py-1.5">
              <span className="h-2 w-2 rounded-full bg-[#B9FF66] ring-1 ring-[#191A23]" aria-hidden="true" />
              <span className="text-[12px] font-medium text-[#191A23]">
                Khusus localhost · Hybrid DAST &amp; Local SAST berbasis OWASP Top 10:2025
              </span>
            </div>

            <h1
              id="hero-heading"
              tabIndex={-1}
              className="text-[38px] font-bold leading-[1.04] tracking-[-0.035em] text-[#191A23] sm:text-[48px] xl:text-[54px]"
            >
              Audit Keamanan Web Lokal Hasil AI Coding Sebelum Terlambat.
            </h1>

            <p className="max-w-[510px] text-[16px] leading-[1.55] text-[#5C5E6B] sm:text-[17px]">
              Cursor, Copilot, dan Antigravity menulis kode yang &ldquo;penting jalan&rdquo;.
              VibeSec menguji aplikasimu langsung di{' '}
              <code className="font-mono text-[15px] text-[#191A23]">http://localhost</code>{' '}
              berbasis standar <strong>OWASP Top 10:2025</strong> (Hybrid DAST + Local SAST), lalu
              menyusun prompt perbaikan siap tempel untuk AI editor.
            </p>

            <div className="flex flex-wrap items-center gap-5">
              <Link
                to="/register"
                className="inline-flex items-center gap-2.5 rounded-[12px] bg-[#191A23] px-[22px] py-[14px] text-[15px] font-semibold leading-none text-white shadow-[4px_4px_0px_0px_#B9FF66] transition-transform duration-150 hover:-translate-x-[1px] hover:-translate-y-[1px] hover:shadow-[5px_5px_0px_0px_#B9FF66]"
              >
                <span>Daftar Gratis via OTP</span>
                <span className="text-[16px] font-bold text-[#B9FF66]" aria-hidden="true">↗</span>
              </Link>

              <button
                type="button"
                onClick={() => handleCopy('npx -y vibesec-agent@latest', setCliCopied)}
                title="Klik untuk menyalin perintah CLI"
                className="inline-flex items-center gap-2 rounded-[10px] bg-[#F6F6F8] px-3.5 py-3 font-mono text-[13px] text-[#191A23] transition-colors hover:bg-[#ECECF0] cursor-pointer"
              >
                <span className="font-bold">$</span>
                <span>npx -y vibesec-agent@latest</span>
                {cliCopied ? (
                  <Check className="ml-1 h-3.5 w-3.5 text-[#191A23]" aria-hidden="true" />
                ) : (
                  <Copy className="ml-1 h-3.5 w-3.5 text-[#5C5E6B]" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>

          {/* Right visual: Playwright Browser Mockup (Figma 7:68) */}
          <div className="relative w-full max-w-[680px] pt-8 pb-12 sm:px-2 xl:h-[590px] xl:px-0 xl:py-0">
            {/* Floating Ethical Stamp top-right */}
            <div className="absolute right-0 top-0 z-20 rotate-6 sm:right-2 xl:right-[-8px] xl:top-1">
              <div className="flex items-center gap-2.5 rounded-[14px] border-2 border-[#191A23] bg-white px-3 py-2.5 shadow-[4px_4px_0px_0px_#191A23]">
                <img
                  src="/brand/logo-emblem.png"
                  alt=""
                  className="h-9 w-9 shrink-0 object-contain"
                />
                <div className="leading-tight">
                  <p className="text-[12px] font-bold text-[#191A23]">Ethical Stamp</p>
                  <p className="font-mono text-[10px] text-[#5C5E6B]">target: 127.0.0.1 only</p>
                </div>
              </div>
            </div>

            {/* Browser Window */}
            <div className="relative overflow-hidden rounded-[16px] border-2 border-[#191A23] bg-white shadow-[8px_8px_0px_0px_#191A23] xl:ml-10 xl:mt-10 xl:h-[500px] xl:w-[640px]">
              {/* Title bar */}
              <div className="flex flex-wrap items-center gap-2.5 border-b border-[#D9DAE0] bg-[#F6F6F8] px-4 py-3 sm:flex-nowrap sm:gap-3.5">
                <img
                  src="/landing/window-dots.svg"
                  alt=""
                  className="h-3 w-[50px] shrink-0"
                />
                <div className="flex shrink-0 items-center gap-2 rounded-[8px] border-[1.5px] border-[#D9DAE0] bg-white px-2.5 py-1.5">
                  <img
                    src="/brand/logo-emblem.png"
                    alt=""
                    className="h-4 w-4 object-contain"
                  />
                  <span className="text-[12px] font-medium text-[#191A23]">TugasKu</span>
                </div>
                <div className="flex min-w-0 flex-1 items-center gap-2 rounded-[8px] border-[1.5px] border-[#191A23] bg-white px-3 py-1.5">
                  <Globe className="h-3.5 w-3.5 shrink-0 text-[#5C5E6B]" aria-hidden="true" />
                  <span className="truncate font-mono text-[12px] font-medium text-[#191A23]">
                    http://localhost:3000/register
                  </span>
                </div>
                <span className="shrink-0 rounded-[6px] border border-[#191A23] bg-[#B9FF66] px-2 py-1 font-mono text-[10px] font-bold text-[#191A23]">
                  PLAYWRIGHT
                </span>
              </div>

              {/* #vibesec-overlay status bar */}
              <div className="flex items-center justify-between bg-[#191A23] px-4 py-2 font-mono text-[11px]">
                <span className="font-bold text-[#B9FF66]">
                  Overlay VibeSec: Halaman Publik, BFS d=1/2
                </span>
                <span className="text-[#9A9CA8]">elemen 07 / 19</span>
              </div>

              {/* Simulated Viewport localhost:3000 */}
              <div className="relative bg-[#F1F5F9] pb-10">
                {/* Mini app header */}
                <div className="flex items-center justify-between border-b border-[#E2E8F0] bg-white px-6 py-3 text-[#334155]">
                  <span className="text-[14px] font-bold">📚 TugasKu</span>
                  <div className="flex gap-4 text-[12px]">
                    <span>Beranda</span>
                    <span>Masuk</span>
                  </div>
                </div>

                {/* Mini register form with active bounding boxes */}
                <div className="mx-auto mt-7 w-[90%] max-w-[320px] rounded-[12px] border border-[#E2E8F0] bg-white p-[22px]">
                  <p className="text-[17px] font-bold text-[#0F172A]">Buat Akun TugasKu</p>

                  {/* Active BBox target #1 */}
                  <div className="relative mt-6">
                    <div className="absolute -left-2 -top-6 z-10 inline-flex max-w-[calc(100%+16px)] flex-wrap items-center gap-1.5 border-[1.5px] border-[#191A23] bg-[#B9FF66] px-2 py-0.5 font-mono text-[10px] leading-tight text-[#191A23]">
                      <span className="font-bold">[DOM TARGET: input#username]</span>
                      <span>Injecting XSS Safe Probe...</span>
                    </div>
                    <div className="-mx-2 rounded-[2px] border-[2.5px] border-[#B9FF66] bg-[#B9FF66]/15 p-2">
                      <p className="text-[11px] font-semibold text-[#334155]">Username</p>
                      <div className="mt-1 overflow-hidden rounded-[6px] border border-[#CBD5E1] bg-white px-2.5 py-2">
                        <p className="truncate font-mono text-[12px] text-[#0F172A]">
                          {`"><vibesec-xss-test data-id="1">`}
                        </p>
                      </div>
                    </div>
                  </div>

                  {/* Queued BBox #2 */}
                  <div className="relative mt-2.5 -mx-2 border border-dashed border-[#191A23] p-2">
                    <span className="absolute right-2 top-1 font-mono text-[9px] text-[#5C5E6B]">
                      antrian #2
                    </span>
                    <p className="text-[11px] font-semibold text-[#334155]">Email</p>
                    <div className="mt-1 rounded-[6px] border border-[#CBD5E1] bg-white px-2.5 py-2 text-[12px] text-[#0F172A]">
                      budi@kampus.ac.id
                    </div>
                  </div>

                  {/* Queued BBox #3 */}
                  <div className="relative mt-2 -mx-2 border border-dashed border-[#191A23] p-2">
                    <span className="absolute right-2 top-1 font-mono text-[9px] text-[#5C5E6B]">
                      antrian #3
                    </span>
                    <p className="text-[11px] font-semibold text-[#334155]">Password</p>
                    <div className="mt-1 rounded-[6px] border border-[#CBD5E1] bg-white px-2.5 py-2 text-[12px] text-[#0F172A]">
                      ••••••••••
                    </div>
                  </div>

                  <div className="mt-3 rounded-[6px] bg-[#334155] py-2.5 text-center text-[13px] font-semibold text-white">
                    Daftar
                  </div>
                </div>
              </div>
            </div>

            {/* Floating Backend Sniffer Badge bottom-left */}
            <div className="absolute bottom-0 left-0 z-20 rounded-[12px] bg-[#191A23] px-4 py-3 shadow-[4px_4px_0px_0px_#B9FF66] xl:bottom-[46px] xl:left-0">
              <div className="flex items-center gap-1.5 font-mono text-[12px] font-bold text-[#B9FF66]">
                <Radio className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Intercepting Backend API at localhost:5000</span>
              </div>
              <p className="mt-1 font-mono text-[11px] text-[#9A9CA8]">
                POST /api/auth/register → 201, 38 ms, CORS: *
              </p>
            </div>
          </div>
        </section>

        {/* Trust Strip */}
        <section
          id="owasp-top-10"
          aria-label="Standar dan teknologi utama VibeSec"
          className="mx-auto w-full max-w-[1240px] px-6 xl:px-0"
        >
          <div className="flex flex-wrap items-center justify-between gap-6 border-y-[1.5px] border-[#191A23] py-7">
            {TRUST_ITEMS.map((item) => (
              <span
                key={item}
                className="text-[17px] font-bold tracking-[-0.01em] text-[#191A23]/55 sm:text-[18px]"
              >
                {item}
              </span>
            ))}
          </div>
        </section>

        {/* Fitur DAST Section */}
        <section id="fitur-dast" className="mx-auto w-full max-w-[1240px] px-6 pt-20 xl:px-0 xl:pt-[88px]">
          <div className="flex flex-col items-start gap-5 pb-10 md:flex-row md:items-center md:gap-10">
            <h2 className="rounded-[8px] bg-[#B9FF66] px-2.5 py-0.5 text-[32px] font-semibold tracking-[-0.02em] text-[#191A23] sm:text-[36px]">
              Fitur DAST
            </h2>
            <p className="max-w-[560px] text-[15px] leading-[1.5] text-[#191A23]">
              Empat hal yang membuat VibeSec beda dari ZAP: kamu bisa melihat robotnya bekerja,
              dan hasilnya langsung dipakai untuk memperbaiki kode.
            </p>
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            {/* Card 1: Visual Bounding Box */}
            <article className="flex min-h-[344px] flex-col justify-between gap-6 rounded-[40px] border-2 border-[#191A23] bg-[#F6F6F8] p-8 shadow-[0px_6px_0px_0px_#191A23] sm:flex-row sm:p-11">
              <div className="flex flex-col justify-between gap-6 sm:w-[250px]">
                <div className="flex flex-col items-start gap-1">
                  <span className="rounded-[6px] bg-[#B9FF66] px-2 py-0.5 text-[24px] font-semibold leading-tight tracking-[-0.01em] text-[#191A23] sm:text-[26px]">
                    Visual Bounding
                  </span>
                  <span className="rounded-[6px] bg-[#B9FF66] px-2 py-0.5 text-[24px] font-semibold leading-tight tracking-[-0.01em] text-[#191A23] sm:text-[26px]">
                    Box
                  </span>
                  <p className="mt-2 text-[13px] leading-[1.5] text-[#5C5E6B]">
                    Kotak lime bergerak menyorot setiap{' '}
                    <code className="font-mono text-[#191A23]">&lt;input&gt;</code>,{' '}
                    <code className="font-mono text-[#191A23]">&lt;form&gt;</code>, dan{' '}
                    <code className="font-mono text-[#191A23]">&lt;a&gt;</code> yang sedang diuji.
                  </p>
                </div>

                <a
                  href="#cara-kerja"
                  className="inline-flex items-center gap-3.5 text-[15px] font-medium text-[#191A23] group"
                >
                  <span className="flex h-10 w-10 items-center justify-center rounded-full bg-[#191A23] text-[18px] font-bold text-[#B9FF66] transition-transform group-hover:scale-105">
                    ↗
                  </span>
                  <span className="group-hover:underline">Pelajari detail</span>
                </a>
              </div>

              {/* Illustration bbox */}
              <div className="relative h-[200px] w-[230px] shrink-0 self-center" aria-hidden="true">
                <div className="absolute left-2.5 top-5 h-8 w-[180px] rounded-[6px] border-[1.5px] border-[#191A23] bg-white" />
                <div className="absolute left-2.5 top-[70px] h-8 w-[200px] rounded-[6px] border-[1.5px] border-[#191A23] bg-white" />
                <div className="absolute left-2.5 top-[120px] h-8 w-[150px] rounded-[6px] border-[1.5px] border-[#191A23] bg-white" />
                <div className="absolute left-0.5 top-[64px] h-[44px] w-[196px] border-2 border-[#191A23] bg-[#B9FF66]/25" />
                <div className="absolute left-4 top-[123px] h-[26px] w-[166px] border border-dashed border-[#191A23]" />
                <span className="absolute left-0.5 top-[44px] bg-[#191A23] px-1.5 py-0.5 font-mono text-[9px] font-bold text-[#B9FF66]">
                  &lt;form#login&gt;
                </span>
                <span className="absolute left-[180px] top-[96px] text-[28px] leading-none text-[#191A23]">
                  ➤
                </span>
              </div>
            </article>

            {/* Card 2: Two-Phase DAST */}
            <article className="surface-dark flex min-h-[344px] flex-col justify-between gap-6 rounded-[40px] border-2 border-[#191A23] bg-[#191A23] p-8 text-white shadow-[0px_6px_0px_0px_#191A23] sm:flex-row sm:p-11">
              <div className="flex flex-col justify-between gap-6 sm:w-[250px]">
                <div className="flex flex-col items-start gap-1">
                  <span className="rounded-[6px] bg-white px-2 py-0.5 text-[24px] font-semibold leading-tight tracking-[-0.01em] text-[#191A23] sm:text-[26px]">
                    Two-Phase
                  </span>
                  <span className="rounded-[6px] bg-white px-2 py-0.5 text-[24px] font-semibold leading-tight tracking-[-0.01em] text-[#191A23] sm:text-[26px]">
                    DAST
                  </span>
                  <p className="mt-2 text-[13px] leading-[1.5] text-[#9A9CA8]">
                    Jelajahi halaman publik, lalu jeda interaktif agar kamu login manual sebelum
                    memindai halaman privat (bisa digabung dengan Local SAST).
                  </p>
                </div>

                <a
                  href="#cara-kerja"
                  className="inline-flex items-center gap-3.5 text-[15px] font-medium text-white group"
                >
                  <span className="flex h-10 w-10 items-center justify-center rounded-full bg-[#B9FF66] text-[18px] font-bold text-[#191A23] transition-transform group-hover:scale-105">
                    ↗
                  </span>
                  <span className="group-hover:underline">Pelajari detail</span>
                </a>
              </div>

              {/* Illustration two-phase */}
              <div className="relative h-[210px] w-[230px] shrink-0 self-center" aria-hidden="true">
                <div className="absolute left-2.5 top-2 flex items-center gap-2 rounded-[10px] border-[1.5px] border-[#191A23] bg-[#B9FF66] px-2.5 py-2">
                  <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#191A23] font-mono text-[10px] font-bold text-[#B9FF66]">
                    01
                  </span>
                  <span className="text-[12px] font-semibold text-[#191A23]">Halaman Publik, BFS d≤2</span>
                </div>
                <div className="absolute left-7 top-[48px] h-6 w-[2px] bg-[#B9FF66]" />
                <div className="absolute left-2.5 top-[78px] flex items-center gap-2 rounded-[10px] border-[1.5px] border-[#9A9CA8] bg-[#2A2B36] px-2.5 py-2">
                  <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#191A23] text-white">
                    <Pause className="h-3.5 w-3.5" />
                  </span>
                  <span className="text-[12px] font-semibold text-white">Jeda Login Manual</span>
                </div>
                <div className="absolute left-7 top-[118px] h-6 w-[2px] bg-[#B9FF66]" />
                <div className="absolute left-2.5 top-[148px] flex items-center gap-2 rounded-[10px] border-[1.5px] border-[#191A23] bg-[#B9FF66] px-2.5 py-2">
                  <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#191A23] font-mono text-[10px] font-bold text-[#B9FF66]">
                    02
                  </span>
                  <span className="text-[12px] font-semibold text-[#191A23]">Halaman Privat, DOM Diff</span>
                </div>
                <p className="absolute left-[110px] top-[192px] font-mono text-[10px] text-[#9A9CA8]">
                  ΔT = Tpost \ Tpre
                </p>
              </div>
            </article>

            {/* Card 3: Multi-Port & Backend Sniffer */}
            <article className="surface-dark flex min-h-[344px] flex-col justify-between gap-6 rounded-[40px] border-2 border-[#191A23] bg-[#191A23] p-8 text-white shadow-[0px_6px_0px_0px_#191A23] sm:flex-row sm:p-11">
              <div className="flex flex-col justify-between gap-6 sm:w-[250px]">
                <div className="flex flex-col items-start gap-1">
                  <span className="rounded-[6px] bg-white px-2 py-0.5 text-[24px] font-semibold leading-tight tracking-[-0.01em] text-[#191A23] sm:text-[26px]">
                    Multi-Port &amp;
                  </span>
                  <span className="rounded-[6px] bg-white px-2 py-0.5 text-[24px] font-semibold leading-tight tracking-[-0.01em] text-[#191A23] sm:text-[26px]">
                    Backend Sniffer
                  </span>
                  <p className="mt-2 text-[13px] leading-[1.5] text-[#9A9CA8]">
                    Frontend :3000 memanggil :5000? Port backend ikut diuji otomatis.
                  </p>
                </div>

                <a
                  href="#cara-kerja"
                  className="inline-flex items-center gap-3.5 text-[15px] font-medium text-white group"
                >
                  <span className="flex h-10 w-10 items-center justify-center rounded-full bg-[#B9FF66] text-[18px] font-bold text-[#191A23] transition-transform group-hover:scale-105">
                    ↗
                  </span>
                  <span className="group-hover:underline">Pelajari detail</span>
                </a>
              </div>

              {/* Illustration ports */}
              <div className="flex w-[240px] shrink-0 flex-col justify-center gap-5 self-center" aria-hidden="true">
                <div className="flex items-center justify-between gap-2">
                  <div className="rounded-[12px] border-[1.5px] border-white bg-[#2A2B36] px-3 py-2.5 font-mono">
                    <p className="text-[20px] font-bold leading-none text-white">:3000</p>
                    <p className="mt-1 text-[10px] text-[#9A9CA8]">frontend</p>
                  </div>
                  <div className="flex flex-col items-center gap-1">
                    <span className="font-mono text-[9px] text-[#B9FF66]">fetch →</span>
                    <div className="h-[2px] w-11 bg-[#B9FF66]" />
                    <div className="flex gap-1.5 pt-0.5">
                      <span className="h-1.5 w-1.5 rounded-full bg-[#B9FF66]" />
                      <span className="h-1.5 w-1.5 rounded-full bg-[#B9FF66]" />
                      <span className="h-1.5 w-1.5 rounded-full bg-[#B9FF66]" />
                    </div>
                  </div>
                  <div className="rounded-[12px] border-[1.5px] border-white bg-[#B9FF66] px-3 py-2.5 font-mono text-[#191A23]">
                    <p className="text-[20px] font-bold leading-none">:5000</p>
                    <p className="mt-1 text-[10px]">backend api</p>
                  </div>
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {['CORS', 'HSTS', 'Headers', 'Bypass 401'].map((chip) => (
                    <span
                      key={chip}
                      className="rounded-full border border-[#9A9CA8] px-2.5 py-1 font-mono text-[10px] text-white"
                    >
                      {chip}
                    </span>
                  ))}
                </div>

                <p className="font-mono text-[10px] text-[#9A9CA8]">
                  Network Interceptor: XHR, fetch, axios
                </p>
              </div>
            </article>

            {/* Card 4: Prompt Perbaikan VibeSec Agent */}
            <article className="flex min-h-[344px] flex-col justify-between gap-6 rounded-[40px] border-2 border-[#191A23] bg-[#F6F6F8] p-8 shadow-[0px_6px_0px_0px_#191A23] sm:flex-row sm:p-11">
              <div className="flex flex-col justify-between gap-6 sm:w-[250px]">
                <div className="flex flex-col items-start gap-1">
                  <span className="rounded-[6px] bg-[#B9FF66] px-2 py-0.5 text-[24px] font-semibold leading-tight tracking-[-0.01em] text-[#191A23] sm:text-[26px]">
                    Prompt Perbaikan
                  </span>
                  <span className="rounded-[6px] bg-[#B9FF66] px-2 py-0.5 text-[24px] font-semibold leading-tight tracking-[-0.01em] text-[#191A23] sm:text-[26px]">
                    VibeSec Agent
                  </span>
                  <p className="mt-2 text-[13px] leading-[1.5] text-[#5C5E6B]">
                    Temuan teknis diterjemahkan jadi prompt 1-klik untuk Cursor atau Copilot.
                  </p>
                </div>

                <a
                  href="#cara-kerja"
                  className="inline-flex items-center gap-3.5 text-[15px] font-medium text-[#191A23] group"
                >
                  <span className="flex h-10 w-10 items-center justify-center rounded-full bg-[#191A23] text-[18px] font-bold text-[#B9FF66] transition-transform group-hover:scale-105">
                    ↗
                  </span>
                  <span className="group-hover:underline">Pelajari detail</span>
                </a>
              </div>

              {/* Interactive Prompt preview card */}
              <div className="flex w-full max-w-[244px] shrink-0 flex-col gap-3 self-center rounded-[14px] border-2 border-[#191A23] bg-white p-3.5 shadow-[4px_4px_0px_0px_#191A23]">
                <div className="flex items-center gap-1.5">
                  <span className="rounded-[4px] bg-[#6C5CE7] px-1.5 py-0.5 font-mono text-[9px] font-bold text-white">
                    VIBESEC AGENT
                  </span>
                  <span className="font-mono text-[10px] text-[#5C5E6B]">A05, XSS</span>
                </div>
                <p className="font-mono text-[10px] leading-[1.5] text-[#191A23]">
                  &ldquo;Escape output di komponen RegisterForm.jsx: render username via
                  textContent, bukan innerHTML. Tambahkan validasi regex
                  ^[a-z0-9_]&#123;3,20&#125;$...&rdquo;
                </p>
                <button
                  type="button"
                  onClick={() => handleCopy(SAMPLE_AI_PROMPT, setPromptCopied)}
                  className="inline-flex items-center justify-center gap-2 rounded-[12px] border-2 border-[#191A23] bg-[#B9FF66] px-4 py-3 text-[14px] font-semibold text-[#191A23] shadow-[4px_4px_0px_0px_#191A23] transition-transform active:translate-x-[2px] active:translate-y-[2px] cursor-pointer"
                >
                  <span>{promptCopied ? 'Prompt Disalin!' : 'Salin Prompt'}</span>
                  {promptCopied ? (
                    <Check className="h-4 w-4" aria-hidden="true" />
                  ) : (
                    <Zap className="h-4 w-4" aria-hidden="true" />
                  )}
                </button>
              </div>
            </article>
          </div>
        </section>

        {/* Cara Kerja Section */}
        <section id="cara-kerja" className="mx-auto w-full max-w-[1240px] px-6 pt-20 xl:px-0 xl:pt-[88px]">
          <div className="flex flex-col items-start gap-5 pb-10 md:flex-row md:items-center md:gap-10">
            <h2 className="rounded-[8px] bg-[#B9FF66] px-2.5 py-0.5 text-[32px] font-semibold tracking-[-0.02em] text-[#191A23] sm:text-[36px]">
              Cara Kerja
            </h2>
            <p className="max-w-[560px] text-[15px] leading-[1.5] text-[#191A23]">
              Tiga langkah dari URL localhost sampai skor dan prompt perbaikan. Tanpa upload kode,
              tanpa memilih folder.
            </p>
          </div>

          <div className="surface-dark grid gap-8 rounded-[40px] bg-[#191A23] p-8 text-white md:grid-cols-3 md:gap-0 md:p-14">
            <div className="flex flex-col gap-3 md:border-r md:border-[#9A9CA8]/40 md:pr-9">
              <span className="font-mono text-[13px] font-bold text-[#B9FF66]">01</span>
              <h3 className="text-[20px] font-semibold text-white">Input URL lokal</h3>
              <p className="text-[14px] leading-[1.55] text-[#9A9CA8]">
                Masukkan nama proyek dan http://localhost:3000. Server menolak domain apa pun
                selain localhost &amp; 127.0.0.1.
              </p>
              <p className="mt-1 font-mono text-[12px] text-[#B9FF66]">
                session_token: VS-7741-K9P ↗
              </p>
            </div>

            <div className="flex flex-col gap-3 md:border-r md:border-[#9A9CA8]/40 md:px-9">
              <span className="font-mono text-[13px] font-bold text-[#B9FF66]">02</span>
              <h3 className="text-[20px] font-semibold text-white">Agent memindai 2 fase</h3>
              <p className="text-[14px] leading-[1.55] text-[#9A9CA8]">
                Chromium terbuka di laptopmu. BFS halaman publik, jeda login, lalu DOM diffing +
                auto-hover menu profil.
              </p>
              <p className="mt-1 font-mono text-[12px] text-[#B9FF66]">
                A01, A02, A03, A04, A05, A07, A08, A09 · OWASP 2025 ↗
              </p>
            </div>

            <div className="flex flex-col gap-3 md:pl-9">
              <span className="font-mono text-[13px] font-bold text-[#B9FF66]">03</span>
              <h3 className="text-[20px] font-semibold text-white">Laporan + prompt AI</h3>
              <p className="text-[14px] leading-[1.55] text-[#9A9CA8]">
                Skor 0–100 &amp; grade A–F, bukti selector/URL, penjelasan bahasa awam, dan prompt
                siap tempel.
              </p>
              <p className="mt-1 font-mono text-[12px] text-[#B9FF66]">
                Re-Scan → grafik Before vs After ↗
              </p>
            </div>
          </div>
        </section>

        {/* CTA Banner */}
        <section id="dokumentasi" className="mx-auto w-full max-w-[1240px] px-6 pt-20 xl:px-0 xl:pt-[100px]">
          <div className="flex flex-col items-center justify-between gap-10 rounded-[40px] bg-[#F6F6F8] p-8 md:flex-row md:p-16">
            <div className="flex max-w-[560px] flex-col items-start gap-4">
              <h2 className="text-[28px] font-semibold leading-tight tracking-[-0.02em] text-[#191A23] sm:text-[32px]">
                Siap audit sebelum sidang atau deploy?
              </h2>
              <p className="max-w-[520px] text-[15px] leading-[1.55] text-[#5C5E6B]">
                Daftar dengan email aktif, verifikasi 6 digit OTP, dan kamu langsung dapat 5 kali
                audit DAST per hari. Gratis, karena targetnya cuma laptopmu sendiri.
              </p>
              <Link
                to="/register"
                className="mt-2 inline-flex items-center gap-2.5 rounded-[12px] bg-[#191A23] px-[22px] py-[14px] text-[15px] font-semibold leading-none text-white shadow-[4px_4px_0px_0px_#B9FF66] transition-transform duration-150 hover:-translate-x-[1px] hover:-translate-y-[1px]"
              >
                <span>Daftar &amp; Verifikasi OTP</span>
                <span className="text-[16px] font-bold text-[#B9FF66]" aria-hidden="true">↗</span>
              </Link>
            </div>

            {/* CTA Emblem Orbit (exact Figma assets) */}
            <div className="relative h-[240px] w-[320px] shrink-0" aria-hidden="true">
              <img
                src="/landing/orbit-1.svg"
                alt=""
                className="absolute left-[20px] top-[70px] h-[110px] w-[280px]"
              />
              <img
                src="/landing/orbit-2.svg"
                alt=""
                className="absolute left-[40px] top-[50px] h-[150px] w-[240px]"
              />
              <img
                src="/brand/logo-emblem.png"
                alt=""
                className="absolute left-[100px] top-[60px] h-[120px] w-[120px] object-contain"
              />
              <img
                src="/landing/star-lg.svg"
                alt=""
                className="absolute left-[60px] top-[160px] h-[64px] w-[64px]"
              />
              <img
                src="/landing/star-sm.svg"
                alt=""
                className="absolute left-[250px] top-[30px] h-[28px] w-[28px]"
              />
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer id="kebijakan-etis" className="mx-auto mt-16 w-full max-w-[1240px] px-6 pb-16 xl:px-0">
        <div className="flex flex-col gap-7 border-t-2 border-[#191A23] pt-9">
          <div className="flex flex-wrap items-center justify-between gap-6">
            <Link to="/" aria-label="VibeSec Beranda">
              <img
                src="/brand/logo-wordmark.png"
                alt="VibeSec"
                className="h-[43px] w-auto object-contain"
              />
            </Link>
            <nav aria-label="Navigasi footer">
              <ul className="flex flex-wrap items-center gap-6 text-[14px] font-medium text-[#191A23] sm:gap-8">
                <li>
                  <a href="#fitur-dast" className="hover:underline underline-offset-4">
                    Fitur DAST
                  </a>
                </li>
                <li>
                  <a href="#cara-kerja" className="hover:underline underline-offset-4">
                    Cara Kerja
                  </a>
                </li>
                <li>
                  <a href="#owasp-top-10" className="hover:underline underline-offset-4">
                    OWASP Top 10
                  </a>
                </li>
                <li>
                  <a href="#dokumentasi" className="hover:underline underline-offset-4">
                    Dokumentasi
                  </a>
                </li>
                <li>
                  <a href="#kebijakan-etis" className="hover:underline underline-offset-4">
                    Kebijakan Etis
                  </a>
                </li>
              </ul>
            </nav>
          </div>

          <div className="flex items-start gap-3.5 rounded-[14px] border-[1.5px] border-[#191A23] bg-[#B9FF66]/35 px-5 py-4 sm:items-center">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-[#191A23] sm:mt-0" aria-hidden="true" />
            <p className="text-[13px] leading-[1.5] text-[#191A23]">
              <strong>Disclaimer etis:</strong> VibeSec hanya menerima{' '}
              <code className="font-mono">http://localhost:&lt;port&gt;</code> dan{' '}
              <code className="font-mono">http://127.0.0.1:&lt;port&gt;</code>. Validasi
              dilakukan berlapis di web, server, dan local agent. Jangan gunakan alat ini untuk
              menguji sistem milik pihak lain tanpa izin.
            </p>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-4 font-mono text-[12px] text-[#5C5E6B]">
            <p>© 2026 VibeSec · vibesec.tifpsdku.com · Proyek Tugas Akhir</p>
            <p>Dibangun dengan React, Express, Prisma, Playwright</p>
          </div>
        </div>
      </footer>
    </div>
  );
}
