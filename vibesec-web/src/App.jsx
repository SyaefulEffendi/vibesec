import { Link, Navigate, Route, Routes } from 'react-router-dom';
import LandingPage from './pages/LandingPage';

function StageTwoPlaceholder({ title, description }) {
  return (
    <main className="flex min-h-screen flex-col items-center justify-center bg-[#F6F6F8] px-6 text-center text-[#191A23]">
      <div className="max-w-md rounded-[20px] border-2 border-[#191A23] bg-white p-8 shadow-[6px_6px_0px_0px_#191A23]">
        <img
          src="/brand/logo-wordmark.png"
          alt="VibeSec"
          className="mx-auto h-10 w-auto object-contain"
        />
        <h1 className="mt-5 text-[24px] font-bold">{title}</h1>
        <p className="mt-2 text-[14px] leading-relaxed text-[#5C5E6B]">{description}</p>
        <Link
          to="/"
          className="mt-6 inline-flex items-center gap-2 rounded-[12px] bg-[#191A23] px-5 py-3 text-[14px] font-semibold text-white shadow-[4px_4px_0px_0px_#B9FF66]"
        >
          <span>← Kembali ke Beranda</span>
        </Link>
      </div>
    </main>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<LandingPage />} />
      <Route
        path="/login"
        element={
          <StageTwoPlaceholder
            title="Halaman Masuk (Tahap 2)"
            description="Autentikasi Login JWT, Register OTP 3 Langkah, dan Lupa Password akan dibangun pada Tahap 2."
          />
        }
      />
      <Route
        path="/register"
        element={
          <StageTwoPlaceholder
            title="Daftar Akun via OTP (Tahap 2)"
            description="Alur pendaftaran 3 langkah (Data Akun → Verifikasi OTP 6 Digit → Buat Password) akan dibangun pada Tahap 2."
          />
        }
      />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
