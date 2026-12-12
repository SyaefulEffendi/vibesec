import { Zap } from 'lucide-react';
import { Button } from './components/ui/Button';
import { Card } from './components/ui/Card';
import { DailyQuotaCard } from './components/ui/DailyQuotaCard';
import { OwaspTag } from './components/ui/OwaspTag';
import { ScoreGauge } from './components/ui/ScoreGauge';
import { StatusBadge } from './components/ui/StatusBadge';

const SWATCHES = [
  { name: 'Ink Black', hex: '#191A23', token: 'color/ink', bg: 'bg-[#191A23]' },
  { name: 'Acid Lime', hex: '#B9FF66', token: 'color/signal', bg: 'bg-[#B9FF66]' },
  { name: 'White', hex: '#FFFFFF', token: 'color/surface', bg: 'bg-white' },
  { name: 'Base Gray', hex: '#F6F6F8', token: 'color/canvas', bg: 'bg-[#F6F6F8]' },
  { name: 'Finding Red', hex: '#FE6B6B', token: 'hanya penanda temuan', bg: 'bg-[#FE6B6B]' },
  { name: 'Logo Violet', hex: '#6C5CE7', token: 'logo dan AI saja', bg: 'bg-[#6C5CE7]' },
];

export default function App() {
  return (
    <div className="min-h-screen bg-[#F6F6F8] px-6 py-10 md:px-14">
      <a
        href="#main-content"
        className="visually-hidden fixed left-4 top-4 z-50 rounded-[8px] border-2 border-[#191A23] bg-[#B9FF66] px-4 py-2 font-semibold text-[#191A23]"
      >
        Lewati ke konten utama
      </a>

      <header className="mx-auto flex max-w-[1328px] flex-wrap items-end justify-between gap-6">
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-[6px] border-[1.5px] border-[#191A23] bg-[#B9FF66] px-2.5 py-1 text-[12px] font-medium text-[#191A23]">
              Foundations · Tahap 1
            </span>
            <span className="font-mono text-[12px] text-[#5C5E6B]">
              vibesec.id, PRD v2.1.0, Pure DAST
            </span>
          </div>
          <h1
            id="main-content"
            tabIndex={-1}
            className="text-[40px] font-bold leading-[1.05] tracking-[-0.03em] text-[#191A23] md:text-[48px]"
          >
            VibeSec Design System
          </h1>
          <p className="max-w-[640px] text-[15px] leading-relaxed text-[#5C5E6B]">
            Ink tegas sebagai struktur, lime sebagai sinyal &ldquo;target sedang
            diuji&rdquo;, merah hanya untuk temuan yang benar-benar terbukti.
          </p>
        </div>

        <div className="flex items-center gap-4">
          <img
            src="/brand/logo-wordmark.png"
            alt="VibeSec Wordmark"
            className="h-[44px] w-auto object-contain"
          />
          <span className="h-10 w-[2px] bg-[#191A23]" aria-hidden="true" />
          <img
            src="/brand/logo-emblem.jpeg"
            alt="VibeSec Emblem"
            className="h-[52px] w-[52px] rounded-[12px] border-2 border-[#191A23] object-cover"
          />
        </div>
      </header>

      <main className="mx-auto mt-8 max-w-[1328px] space-y-6">
        <section aria-label="Palet warna utama" className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6">
          {SWATCHES.map((swatch) => (
            <div
              key={swatch.name}
              className="overflow-hidden rounded-[14px] border-2 border-[#191A23] bg-white shadow-[4px_4px_0px_0px_#191A23]"
            >
              <div className={`h-[70px] w-full border-b-2 border-[#191A23] ${swatch.bg}`} />
              <div className="space-y-1 p-3.5">
                <p className="text-[14px] font-semibold text-[#191A23]">{swatch.name}</p>
                <p className="font-mono text-[12px] font-medium text-[#191A23]">{swatch.hex}</p>
                <p className="font-mono text-[10px] text-[#5C5E6B]">{swatch.token}</p>
              </div>
            </div>
          ))}
        </section>

        <section className="grid gap-6 lg:grid-cols-12">
          <Card className="p-7 lg:col-span-5">
            <p className="text-[12px] font-medium text-[#5C5E6B]">
              Tipografi: Inter dan JetBrains Mono
            </p>
            <div className="mt-4 space-y-3">
              <div>
                <p className="font-mono text-[10px] text-[#9A9CA8]">Display, 48/52 Bold, -3%</p>
                <p className="text-[40px] font-bold leading-[1.05] tracking-[-0.03em] md:text-[48px]">
                  Audit dulu.
                </p>
              </div>
              <div>
                <p className="font-mono text-[10px] text-[#9A9CA8]">H1, 32/38 Bold</p>
                <p className="text-[32px] font-bold tracking-[-0.02em]">Skor Keamanan 74/100</p>
              </div>
              <div>
                <p className="font-mono text-[10px] text-[#9A9CA8]">H2, 24/30 Semi Bold</p>
                <p className="text-[24px] font-semibold tracking-[-0.01em]">A03, Injection</p>
              </div>
              <div>
                <p className="font-mono text-[10px] text-[#9A9CA8]">Mono, 12/18 JetBrains</p>
                <p className="font-mono text-[12px] text-[#191A23]">
                  GET localhost:5000/api/users → 200 OK
                </p>
              </div>
            </div>
          </Card>

          <Card className="space-y-5 p-7 lg:col-span-7">
            <div className="space-y-3">
              <p className="text-[12px] font-medium text-[#5C5E6B]">Tombol</p>
              <div className="flex flex-wrap items-center gap-4">
                <Button variant="primary">
                  <span>Mulai Audit DAST</span>
                  <span className="font-bold text-[#B9FF66]" aria-hidden="true">↗</span>
                </Button>
                <Button variant="secondary">
                  <span>Salin Prompt AI</span>
                  <Zap className="h-4 w-4" aria-hidden="true" />
                </Button>
                <Button variant="ghost">
                  <span>Lihat Laporan</span>
                  <span className="font-bold" aria-hidden="true">→</span>
                </Button>
              </div>
            </div>

            <div className="space-y-3">
              <p className="text-[12px] font-medium text-[#5C5E6B]">
                5 kategori runtime OWASP Top 10
              </p>
              <div className="flex flex-wrap gap-2.5">
                <OwaspTag category="A01" />
                <OwaspTag category="A02" />
                <OwaspTag category="A03" />
                <OwaspTag category="A05" />
                <OwaspTag category="A07" />
              </div>
            </div>

            <div className="space-y-3">
              <p className="text-[12px] font-medium text-[#5C5E6B]">Badge status</p>
              <div className="flex flex-wrap gap-2.5">
                <StatusBadge status="PERINGATAN" />
                <StatusBadge status="INFO" />
                <StatusBadge status="LULUS" />
              </div>
            </div>
          </Card>
        </section>

        <section className="grid gap-6 lg:grid-cols-12">
          <Card variant="dark" shadow="none" className="p-7 lg:col-span-5">
            <p className="mb-4 text-[12px] font-medium text-[#B9FF66]">
              Gauge skor dan grade A–F
            </p>
            <ScoreGauge score={74} />
          </Card>

          <DailyQuotaCard used={1} limit={5} role="USER" className="lg:col-span-4" />

          <Card className="flex flex-col justify-between p-7 lg:col-span-3">
            <div>
              <p className="text-[12px] font-medium text-[#5C5E6B]">
                Status Fondasi Tahap 1
              </p>
              <p className="mt-2 text-[16px] font-semibold text-[#191A23]">
                Siap masuk Tahap 2 (Autentikasi &amp; OTP)
              </p>
              <p className="mt-2 text-[13px] leading-relaxed text-[#5C5E6B]">
                Token warna, tipografi, hard-offset elevation, komponen dasar, dan
                validasi target localhost sudah aktif.
              </p>
            </div>
            <p className="mt-4 font-mono text-[11px] text-[#5C5E6B]">
              radius 6, 8, 12, 20 · stroke 1.5/2px
            </p>
          </Card>
        </section>
      </main>
    </div>
  );
}
