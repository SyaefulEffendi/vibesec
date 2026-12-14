import { Link, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { AppShell } from './components/layout/AppShell';
import { Card } from './components/ui/Card';
import { useAuth } from './context/AuthContext';
import DashboardPage from './pages/DashboardPage';
import ForgotPasswordPage from './pages/ForgotPasswordPage';
import LandingPage from './pages/LandingPage';
import LiveScanPage from './pages/LiveScanPage';
import LoginPage from './pages/LoginPage';
import NewScanPage from './pages/NewScanPage';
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

function ProtectedRoute({ children, adminOnly = false }) {
  const { user, isAuthenticated, loading } = useAuth();
  const location = useLocation();
  if (loading) return <AuthLoadingScreen />;
  if (!isAuthenticated) {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }
  if (adminOnly && user?.role !== 'ADMIN') {
    return <Navigate to="/dashboard" replace />;
  }
  return children;
}

function GuestOnlyRoute({ children }) {
  const { isAuthenticated, loading } = useAuth();
  if (loading) return <AuthLoadingScreen />;
  if (isAuthenticated) return <Navigate to="/dashboard" replace />;
  return children;
}

function UpcomingFeaturePage({ title, phase, description }) {
  return (
    <AppShell>
      <Card className="max-w-2xl space-y-4 p-8">
        <span className="inline-block rounded-[6px] border-[1.5px] border-[#191A23] bg-[#B9FF66] px-2.5 py-1 font-mono text-[11px] font-bold">
          {phase}
        </span>
        <h1 className="text-[28px] font-bold tracking-[-0.02em] text-[#191A23]">{title}</h1>
        <p className="text-[14px] leading-relaxed text-[#5C5E6B]">{description}</p>
        <Link
          to="/dashboard"
          className="inline-flex items-center gap-2 rounded-[12px] bg-[#191A23] px-5 py-3 text-[14px] font-semibold text-white shadow-[4px_4px_0px_0px_#B9FF66]"
        >
          <span>← Kembali ke Dashboard</span>
        </Link>
      </Card>
    </AppShell>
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

      {/* Fase C — Dashboard, Quick Scan Setup, Waiting Agent & Live Scan Monitor */}
      <Route
        path="/dashboard"
        element={
          <ProtectedRoute>
            <DashboardPage />
          </ProtectedRoute>
        }
      />
      <Route
        path="/scan/new"
        element={
          <ProtectedRoute>
            <NewScanPage />
          </ProtectedRoute>
        }
      />
      <Route
        path="/scan/:id"
        element={
          <ProtectedRoute>
            <LiveScanPage />
          </ProtectedRoute>
        }
      />

      {/* Placeholder terintegrasi AppShell untuk Fase F & G */}
      <Route
        path="/history"
        element={
          <ProtectedRoute>
            <UpcomingFeaturePage
              title="Riwayat Audit Proyek"
              phase="Fase F · Sesi 26"
              description="Daftar riwayat audit lengkap per proyek dan garis progres skor (Figma 17) akan diaktifkan pada Fase F."
            />
          </ProtectedRoute>
        }
      />
      <Route
        path="/before-after"
        element={
          <ProtectedRoute>
            <UpcomingFeaturePage
              title="Before vs After (Validasi Sidang TA)"
              phase="Fase F · Sesi 26"
              description="Grafik perbandingan skor dan temuan sebelum vs sesudah perbaikan prompt AI (Figma 06) akan diaktifkan pada Fase F."
            />
          </ProtectedRoute>
        }
      />
      <Route
        path="/owasp"
        element={
          <ProtectedRoute>
            <UpcomingFeaturePage
              title="Referensi OWASP Top 10 Runtime"
              phase="Fase F · Sesi 27"
              description="Dokumentasi ringkas 5 kategori runtime OWASP Top 10 (A01, A02, A03, A05, A07) berbahasa Indonesia akan diaktifkan pada Fase F."
            />
          </ProtectedRoute>
        }
      />
      <Route
        path="/settings"
        element={
          <ProtectedRoute>
            <UpcomingFeaturePage
              title="Pengaturan Akun & Keamanan Sesi"
              phase="Fase F · Sesi 27"
              description="Pengaturan profil, ganti password, dan pencabutan sesi perangkat aktif akan diaktifkan pada Fase F."
            />
          </ProtectedRoute>
        }
      />
      <Route
        path="/admin"
        element={
          <ProtectedRoute adminOnly>
            <UpcomingFeaturePage
              title="Panel Admin & Uji Akurasi Sidang TA"
              phase="Fase G · Sesi 28"
              description="Monitoring sistem, rasio cache hit Gemini, matriks Precision/Recall/F1-Score terhadap vulnerable-test-app, dan Ekspor CSV (Figma 19) akan diaktifkan pada Fase G."
            />
          </ProtectedRoute>
        }
      />

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
