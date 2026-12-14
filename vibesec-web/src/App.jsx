import { Link, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { LogOut, ShieldCheck } from 'lucide-react';
import { Button } from './components/ui/Button';
import { Card } from './components/ui/Card';
import { DailyQuotaCard } from './components/ui/DailyQuotaCard';
import { useAuth } from './context/AuthContext';
import ForgotPasswordPage from './pages/ForgotPasswordPage';
import LandingPage from './pages/LandingPage';
import LoginPage from './pages/LoginPage';
import RegisterOtpPage from './pages/RegisterOtpPage';

function AuthLoadingScreen() {
  return (
    <main className="flex min-h-screen items-center justify-center bg-[#F6F6F8] px-6 text-[#191A23]">
      <div className="rounded-[16px] border-2 border-[#191A23] bg-white px-6 py-4 font-mono text-[13px] font-semibold shadow-[4px_4px_0px_0px_#191A23]">
        Memuat sesi VibeSec...
      </div>
    </main>
  );
}

function ProtectedRoute({ children }) {
  const { isAuthenticated, loading } = useAuth();
  const location = useLocation();
  if (loading) return <AuthLoadingScreen />;
  if (!isAuthenticated) {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }
  return children;
}

function GuestOnlyRoute({ children }) {
  const { isAuthenticated, loading } = useAuth();
  if (loading) return <AuthLoadingScreen />;
  if (isAuthenticated) return <Navigate to="/dashboard" replace />;
  return children;
}

/**
 * Halaman Dashboard sementara pasca Fase B agar alur Login / Register / Reset Password
 * langsung terverifikasi nyata dengan data user & kuota WIB dari /api/auth/me.
 * Akan digantikan oleh AppShell + Dashboard penuh Figma 03 & 12 pada Fase C (Sesi 11).
 */
function DashboardSessionBridge() {
  const { user, quota, logout } = useAuth();

  return (
    <div className="min-h-screen bg-[#F6F6F8] px-6 py-10 text-[#191A23]">
      <header className="mx-auto flex max-w-[960px] flex-wrap items-center justify-between gap-4">
        <Link to="/" className="inline-flex items-center">
          <img
            src="/brand/logo-wordmark.png"
            alt="VibeSec"
            className="h-[40px] w-auto object-contain"
          />
        </Link>
        <div className="flex items-center gap-3">
          <span className="rounded-[8px] border-[1.5px] border-[#191A23] bg-white px-3 py-1.5 font-mono text-[12px] font-bold">
            role: {user?.role}
          </span>
          <Button variant="ghost" size="sm" onClick={logout}>
            <LogOut className="h-4 w-4" aria-hidden="true" />
            <span>Keluar</span>
          </Button>
        </div>
      </header>

      <main className="mx-auto mt-10 grid max-w-[960px] gap-6 md:grid-cols-12">
        <Card className="space-y-4 p-7 md:col-span-7">
          <div className="inline-flex items-center gap-2 rounded-full border-[1.5px] border-[#191A23] bg-[#B9FF66] px-3 py-1 text-[12px] font-semibold">
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Sesi Autentikasi Fase B Aktif</span>
          </div>
          <h1 className="text-[30px] font-bold leading-tight tracking-[-0.02em]">
            Halo, {user?.fullName}!
          </h1>
          <p className="text-[14px] leading-relaxed text-[#5C5E6B]">
            Kamu masuk menggunakan <strong className="text-[#191A23]">{user?.email}</strong>.
            Seluruh modul Autentikasi Fase B (Login JWT, Register OTP 3 Langkah, dan Reset Password
            + Cabut Sesi) sudah aktif dan terhubung ke database MySQL.
          </p>
          <p className="rounded-[12px] bg-[#F6F6F8] p-3.5 font-mono text-[12px] text-[#5C5E6B]">
            Tahap berikutnya: Fase C — Dashboard Lengkap (Figma 03/12), Quick Scan Setup, dan
            WebSocket Room Local Agent.
          </p>
        </Card>

        <div className="md:col-span-5">
          <DailyQuotaCard
            used={quota?.used ?? 0}
            limit={quota?.limit ?? 5}
            role={user?.role || 'USER'}
          />
        </div>
      </main>
    </div>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<LandingPage />} />
      <Route
        path="/login"
        element={
          <GuestOnlyRoute>
            <LoginPage />
          </GuestOnlyRoute>
        }
      />
      <Route
        path="/register"
        element={
          <GuestOnlyRoute>
            <RegisterOtpPage />
          </GuestOnlyRoute>
        }
      />
      <Route path="/lupa-password" element={<ForgotPasswordPage />} />
      <Route path="/forgot-password" element={<ForgotPasswordPage />} />
      <Route
        path="/dashboard"
        element={
          <ProtectedRoute>
            <DashboardSessionBridge />
          </ProtectedRoute>
        }
      />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
