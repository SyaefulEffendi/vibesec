import { Link } from 'react-router-dom';
import { ShieldCheck } from 'lucide-react';

/**
 * Split-screen layout persis Figma Auth Frames (07, 08, 09, 10, 20, 21, 22):
 * - Kiri (~55% desktop): canvas #F6F6F8 dengan header logo + link kanan, kartu form Neo-Brutalist, dan footer keamanan.
 * - Kanan (~45% desktop): panel gelap #191A23 dengan penjelasan kontekstual / pratinjau email / langkah audit.
 */
export function AuthSplitLayout({
  topRight,
  footerNote,
  rightPanel,
  children,
}) {
  return (
    <div className="grid min-h-screen bg-[#F6F6F8] text-[#191A23] lg:grid-cols-[1.15fr_0.95fr]">
      {/* Left column */}
      <div className="flex min-h-screen flex-col justify-between px-6 py-7 sm:px-10 lg:px-14">
        <header className="flex items-center justify-between gap-4">
          <Link to="/" aria-label="Kembali ke beranda VibeSec" className="inline-flex items-center">
            <img
              src="/brand/logo-wordmark.png"
              alt="VibeSec"
              className="h-[38px] w-auto object-contain sm:h-[42px]"
            />
          </Link>
          {topRight && <div className="text-[13px] text-[#5C5E6B]">{topRight}</div>}
        </header>

        <main className="my-8 flex flex-1 items-center justify-center">
          <div className="w-full max-w-[464px] rounded-[20px] border-2 border-[#191A23] bg-white p-7 shadow-[6px_6px_0px_0px_#191A23] sm:p-9">
            {children}
          </div>
        </main>

        <footer className="flex items-center gap-2 text-[12px] text-[#5C5E6B]">
          {footerNote && (
            <>
              <ShieldCheck className="h-4 w-4 shrink-0 text-[#5C5E6B]" aria-hidden="true" />
              <span>{footerNote}</span>
            </>
          )}
        </footer>
      </div>

      {/* Right dark panel */}
      <aside
        aria-label="Informasi keamanan VibeSec"
        className="surface-dark flex flex-col justify-center bg-[#191A23] px-8 py-14 text-white sm:px-14 lg:px-16"
      >
        <div className="mx-auto w-full max-w-[460px]">{rightPanel}</div>
      </aside>
    </div>
  );
}
