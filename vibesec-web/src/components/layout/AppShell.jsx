import { useState } from 'react';
import { Link, NavLink, useNavigate } from 'react-router-dom';
import {
  BarChart2,
  History,
  LayoutGrid,
  LogOut,
  Menu,
  Plus,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';

function getInitials(fullName = '') {
  const parts = String(fullName).trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'VS';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}

export function AppShell({ totalAudits = 0, children }) {
  const { user, quota, logout } = useAuth();
  const navigate = useNavigate();
  const [drawerOpen, setDrawerOpen] = useState(false);

  const isAdmin = user?.role === 'ADMIN';
  const used = quota?.used ?? 0;
  const limit = quota?.limit ?? 5;
  const remaining = isAdmin ? null : Math.max(0, limit - used);

  const navItems = [
    { to: '/dashboard', label: 'Dashboard', icon: LayoutGrid, end: true },
    { to: '/scan/new', label: 'Audit Baru', icon: Plus },
    { to: '/history', label: 'Riwayat Audit', icon: History, badge: totalAudits > 0 ? totalAudits : null },
    { to: '/before-after', label: 'Before vs After', icon: BarChart2 },
    { to: '/owasp', label: 'OWASP Top 10', icon: Shield },
    { to: '/settings', label: 'Pengaturan', icon: SlidersHorizontal },
    ...(isAdmin ? [{ to: '/admin', label: 'Panel Admin', icon: ShieldAlert }] : []),
  ];

  async function handleLogout() {
    await logout();
    navigate('/login', { replace: true });
  }

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between bg-white px-4 py-6">
      <div className="space-y-6">
        <div className="flex items-center justify-between px-2">
          <Link to="/dashboard" className="inline-flex items-center" onClick={() => setDrawerOpen(false)}>
            <img
              src="/brand/logo-wordmark.png"
              alt="VibeSec"
              className="h-[36px] w-auto object-contain"
            />
          </Link>
          <button
            type="button"
            onClick={() => setDrawerOpen(false)}
            aria-label="Tutup navigasi"
            className="inline-flex h-9 w-9 items-center justify-center rounded-[10px] border-[1.5px] border-[#191A23] lg:hidden"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <nav aria-label="Menu utama dashboard">
          <ul className="space-y-1.5">
            {navItems.map((item) => {
              const Icon = item.icon;
              return (
                <li key={item.to}>
                  <NavLink
                    to={item.to}
                    end={item.end}
                    onClick={() => setDrawerOpen(false)}
                    className={({ isActive }) =>
                      `flex items-center justify-between gap-3 rounded-[12px] px-3.5 py-2.5 text-[14px] transition-colors ${
                        isActive
                          ? 'border-2 border-[#191A23] bg-[#B9FF66] font-semibold text-[#191A23] shadow-[2px_2px_0px_0px_#191A23]'
                          : 'border-2 border-transparent font-medium text-[#191A23] hover:bg-[#F6F6F8]'
                      }`
                    }
                  >
                    <span className="flex items-center gap-3">
                      <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>{item.label}</span>
                    </span>
                    {item.badge !== null && item.badge !== undefined && (
                      <span className="rounded-full bg-[#191A23] px-2 py-0.5 font-mono text-[10px] font-bold text-white">
                        {item.badge}
                      </span>
                    )}
                  </NavLink>
                </li>
              );
            })}
          </ul>
        </nav>
      </div>

      {/* Bottom Quota & Profile widgets persis Figma 03 & 12 */}
      <div className="space-y-3 pt-6">
        <div className="surface-dark rounded-[16px] bg-[#191A23] p-4 text-white">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] text-[#9A9CA8]">Sisa kuota</span>
            <span className="font-mono text-[10px] font-bold text-[#B9FF66]">
              {user?.role || 'USER'}
            </span>
          </div>

          {isAdmin ? (
            <div className="mt-1.5">
              <p className="text-[20px] font-bold leading-tight text-[#B9FF66]">Tanpa batas</p>
              <p className="mt-1.5 font-mono text-[10px] text-[#9A9CA8]">
                {used} scan hari ini
              </p>
            </div>
          ) : (
            <>
              <div className="mt-1 flex items-baseline gap-1.5">
                <span className="text-[26px] font-bold leading-none text-white">
                  {remaining} / {limit}
                </span>
                <span className="text-[11px] text-[#9A9CA8]">hari ini</span>
              </div>
              <div className="mt-3 grid grid-cols-5 gap-1" aria-hidden="true">
                {Array.from({ length: limit }).map((_, idx) => {
                  const isRemaining = idx >= used;
                  return (
                    <span
                      key={idx}
                      className={`h-2 rounded-[3px] ${
                        isRemaining ? 'bg-[#B9FF66]' : 'bg-[#2F313E]'
                      }`}
                    />
                  );
                })}
              </div>
              <p className="mt-2.5 font-mono text-[10px] text-[#9A9CA8]">
                {used === 0 ? 'belum dipakai' : `${used} scan terpakai`}, reset 00:00 WIB
              </p>
            </>
          )}
        </div>

        <div className="flex items-center justify-between gap-2.5 rounded-[14px] border-[1.5px] border-[#191A23] bg-white p-2.5">
          <div className="flex min-w-0 items-center gap-2.5">
            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border-[1.5px] border-[#191A23] bg-[#B9FF66] font-mono text-[12px] font-bold text-[#191A23]">
              {getInitials(user?.fullName)}
            </span>
            <div className="min-w-0 leading-tight">
              <p className="truncate text-[12.5px] font-semibold text-[#191A23]">
                {user?.fullName || 'Pengguna'}
              </p>
              <p className="font-mono text-[10px] text-[#5C5E6B]">
                role: {user?.role || 'USER'}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={handleLogout}
            title="Keluar dari VibeSec"
            aria-label="Keluar dari akun"
            className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-[8px] text-[#5C5E6B] hover:bg-[#F6F6F8] hover:text-[#191A23] cursor-pointer"
          >
            <LogOut className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#F6F6F8] text-[#191A23]">
      {/* Mobile Header */}
      <header className="sticky top-0 z-30 flex items-center justify-between border-b-[1.5px] border-[#191A23] bg-white px-4 py-3 lg:hidden">
        <Link to="/dashboard" className="inline-flex items-center">
          <img
            src="/brand/logo-wordmark.png"
            alt="VibeSec"
            className="h-[32px] w-auto object-contain"
          />
        </Link>
        <button
          type="button"
          onClick={() => setDrawerOpen(true)}
          aria-label="Buka menu navigasi"
          className="inline-flex h-10 w-10 items-center justify-center rounded-[10px] border-2 border-[#191A23] bg-white"
        >
          <Menu className="h-5 w-5" aria-hidden="true" />
        </button>
      </header>

      {/* Mobile Drawer Overlay */}
      {drawerOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-[#191A23]/50"
            onClick={() => setDrawerOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-10 h-full w-[264px] border-r-2 border-[#191A23] bg-white shadow-xl">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Desktop Split Layout */}
      <div className="flex min-h-screen">
        <aside className="sticky top-0 hidden h-screen w-[248px] shrink-0 border-r-[1.5px] border-[#191A23] bg-white lg:block">
          {sidebarContent}
        </aside>

        <main className="min-w-0 flex-1 px-5 py-7 sm:px-8 lg:px-10 lg:py-8">
          <div className="mx-auto max-w-[1120px]">{children}</div>
        </main>
      </div>
    </div>
  );
}
