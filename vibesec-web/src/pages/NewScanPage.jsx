import { useLocation } from 'react-router-dom';
import { AppShell } from '../components/layout/AppShell';
import { ScanSetupForm } from '../components/scanner/ScanSetupForm';
import { Card } from '../components/ui/Card';
import { OwaspTag } from '../components/ui/OwaspTag';

const OWASP_RULES = [
  { code: 'A01', desc: 'Bypass halaman/API privat (Incognito) & audit konfigurasi CORS' },
  { code: 'A02', desc: 'HTTP Security Headers, probing /.env & /.git/config, serta mode debug' },
  { code: 'A03', desc: 'Audit Supply Chain package.json/composer.json (CVE, */latest, lockfile)' },
  { code: 'A04', desc: 'API Key bocor di kode/bundel JS/storage (Entropy), HSTS, & secret URL' },
  { code: 'A05', desc: 'Safe probing Reflected/DOM XSS, SQL/NoSQL Injection, & sink kode' },
  { code: 'A07', desc: 'Cookie HttpOnly/SameSite/Secure, form auth, & rate limit login' },
  { code: 'A08', desc: 'Audit SRI integrity= pada aset CDN, unsafe deserialization, & JWT none' },
  { code: 'A09', desc: 'Deteksi kebocoran password/token di console.log/logger & audit gagal login' },
];

export default function NewScanPage() {
  const location = useLocation();
  const presetName = location.state?.presetName || '';
  const presetHostPort = location.state?.presetHostPort || 'localhost:3000';
  const presetScanMode = location.state?.presetScanMode || 'DAST_ONLY';
  const presetLocalFolderPath = location.state?.presetLocalFolderPath || '';

  return (
    <AppShell>
      <div className="space-y-6">
        <header>
          <h1 className="text-[28px] font-bold tracking-[-0.02em] text-[#191A23] sm:text-[32px]">
            Audit Keamanan Baru
          </h1>
          <p className="mt-1 text-[14px] text-[#5C5E6B]">
            Pilih mode Pure DAST (Black-Box) atau Hybrid (DAST + Local SAST) untuk menguji proyek localhost-mu.
          </p>
        </header>

        <div className="grid gap-6 xl:grid-cols-12">
          <div className="xl:col-span-8">
            <ScanSetupForm
              initialProjectName={presetName}
              initialHostPort={presetHostPort}
              initialScanMode={presetScanMode}
              initialLocalFolderPath={presetLocalFolderPath}
            />
          </div>

          <div className="space-y-4 xl:col-span-4">
            <Card variant="dark" shadow="none" className="p-6">
              <h2 className="text-[16px] font-bold text-white">Kategori OWASP Top 10:2025</h2>
              <p className="mt-1 text-[12.5px] leading-relaxed text-[#9A9CA8]">
                Pengujian runtime dilakukan via Playwright, dan pada mode Hybrid dilengkapi analisis kode lokal (AST + Entropy) tanpa upload file.
              </p>
              <ul className="mt-4 space-y-3.5">
                {OWASP_RULES.map((rule) => (
                  <li key={rule.code} className="space-y-1.5">
                    <OwaspTag category={rule.code} />
                    <p className="text-[12px] leading-relaxed text-[#9A9CA8]">{rule.desc}</p>
                  </li>
                ))}
              </ul>
            </Card>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
