import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { AlertCircle, Check, Mail, Monitor, X } from 'lucide-react';
import { AuthSplitLayout } from '../components/layout/AuthSplitLayout';
import { PasswordInput } from '../components/auth/PasswordStrengthField';
import { Button } from '../components/ui/Button';
import { useAuth } from '../context/AuthContext';

const LOCALHOST_RULES_PREVIEW = [
  { url: 'http://localhost:3000', allowed: true, tag: 'diuji' },
  { url: 'http://127.0.0.1:5000', allowed: true, tag: 'diuji' },
  { url: 'https://siakad.kampus.ac.id', allowed: false, tag: 'domain publik' },
  { url: 'http://192.168.1.20:8080', allowed: false, tag: 'bukan loopback' },
];

export default function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const redirectTo = location.state?.from || '/dashboard';

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(true);
  const [errorMsg, setErrorMsg] = useState('');
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setErrorMsg('');

    const trimmedEmail = email.trim().toLowerCase();
    if (!trimmedEmail || !password) {
      setErrorMsg('Email dan password wajib diisi.');
      return;
    }

    setSubmitting(true);
    try {
      await login({ email: trimmedEmail, password, rememberMe });
      navigate(redirectTo, { replace: true });
    } catch (err) {
      const apiMsg =
        err?.response?.data?.message ||
        'Gagal terhubung ke server VibeSec. Pastikan vibesec-server sedang berjalan.';
      setErrorMsg(apiMsg);
    } finally {
      setSubmitting(false);
    }
  }

  const rightPanel = (
    <div className="space-y-6">
      <div className="space-y-3">
        <h2 className="text-[32px] font-bold leading-[1.12] tracking-[-0.025em] text-white sm:text-[38px]">
          Satu-satunya target yang boleh diuji adalah laptopmu sendiri.
        </h2>
        <p className="text-[14px] leading-[1.6] text-[#9A9CA8]">
          Semua active probing (<code className="font-mono text-[#D9DAE0]">/.env</code>,{' '}
          <code className="font-mono text-[#D9DAE0]">/.git</code>, injeksi form) gratis karena
          VibeSec menolak alamat publik. Ini daftar yang dicek setiap kali kamu menekan Mulai Audit.
        </p>
      </div>

      <div className="overflow-hidden rounded-[14px] border border-[#323442] bg-[#22232E]">
        {LOCALHOST_RULES_PREVIEW.map((item, idx) => (
          <div
            key={item.url}
            className={`flex items-center justify-between gap-3 px-4 py-3.5 ${
              idx !== LOCALHOST_RULES_PREVIEW.length - 1 ? 'border-b border-[#2F313E]' : ''
            }`}
          >
            <div className="flex min-w-0 items-center gap-3">
              <span
                className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-[6px] ${
                  item.allowed
                    ? 'bg-[#B9FF66] text-[#191A23]'
                    : 'bg-[#2E303D] text-white'
                }`}
                aria-hidden="true"
              >
                {item.allowed ? (
                  <Check className="h-3.5 w-3.5 stroke-[3]" />
                ) : (
                  <X className="h-3.5 w-3.5 stroke-[3]" />
                )}
              </span>
              <span
                className={`truncate font-mono text-[12.5px] ${
                  item.allowed ? 'font-medium text-white' : 'text-[#9A9CA8]'
                }`}
              >
                {item.url}
              </span>
            </div>

            <span
              className={`shrink-0 font-mono text-[11.5px] font-medium ${
                item.allowed ? 'text-[#B9FF66]' : 'text-[#FE6B6B]'
              }`}
            >
              {item.tag}
            </span>
          </div>
        ))}
      </div>

      <p className="flex items-center gap-2 text-[12.5px] text-[#9A9CA8]">
        <Monitor className="h-4 w-4 shrink-0 text-[#B9FF66]" aria-hidden="true" />
        <span>Dicek tiga kali: di browser, di server, dan di local agent.</span>
      </p>
    </div>
  );

  return (
    <AuthSplitLayout
      topRight={
        <span>
          Belum punya akun?{' '}
          <Link to="/register" className="font-semibold text-[#191A23] hover:underline">
            Daftar
          </Link>
        </span>
      }
      footerNote="Sesi login memakai JWT. Password disimpan sebagai hash bcrypt, tidak pernah dalam bentuk asli."
      rightPanel={rightPanel}
    >
      <div className="space-y-6">
        <div className="space-y-1.5">
          <h1 className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23]">
            Masuk ke VibeSec
          </h1>
          <p className="text-[13.5px] leading-relaxed text-[#5C5E6B]">
            Lanjutkan audit proyek lokalmu. Riwayat skor dan prompt perbaikan tersimpan di akunmu.
          </p>
        </div>

        {errorMsg && (
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-[12px] border-[1.5px] border-[#191A23] bg-[#FFF2F2] px-3.5 py-3 text-[13px] text-[#191A23]"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#FE6B6B]" aria-hidden="true" />
            <span>{errorMsg}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          <div className="space-y-1.5">
            <label htmlFor="login-email" className="block text-[13px] font-semibold text-[#191A23]">
              Email
            </label>
            <div className="relative flex items-center">
              <Mail
                className="pointer-events-none absolute left-3.5 h-4 w-4 text-[#5C5E6B]"
                aria-hidden="true"
              />
              <input
                id="login-email"
                name="email"
                type="email"
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value);
                  if (errorMsg) setErrorMsg('');
                }}
                placeholder="syaeful@student.id"
                autoComplete="username"
                spellCheck={false}
                enterKeyHint="next"
                required
                className="min-h-[48px] w-full rounded-[12px] border-2 border-[#191A23] bg-white py-3 pl-10 pr-4 text-[15px] text-[#191A23] placeholder:text-[#9A9CA8] transition-shadow focus:shadow-[3px_3px_0px_0px_#B9FF66]"
              />
            </div>
          </div>

          <PasswordInput
            id="login-password"
            name="password"
            label="Password"
            value={password}
            onChange={(e) => {
              setPassword(e.target.value);
              if (errorMsg) setErrorMsg('');
            }}
            autoComplete="current-password"
            enterKeyHint="done"
            rightLabel={
              <Link
                to="/lupa-password"
                className="text-[12.5px] font-medium text-[#5C5E6B] hover:text-[#191A23] hover:underline"
              >
                Lupa password?
              </Link>
            }
          />

          <label className="flex cursor-pointer items-center gap-2.5 pt-1 text-[13px] text-[#191A23]">
            <input
              type="checkbox"
              name="rememberMe"
              checked={rememberMe}
              onChange={(e) => setRememberMe(e.target.checked)}
              className="h-4 w-4 rounded-[4px] border-2 border-[#191A23] accent-[#191A23]"
            />
            <span>Tetap masuk di perangkat ini selama 7 hari</span>
          </label>

          <Button
            type="submit"
            variant="primary"
            disabled={submitting}
            className="mt-2 w-full justify-center"
          >
            <span>{submitting ? 'Memeriksa kredensial...' : 'Masuk'}</span>
          </Button>
        </form>

        <p className="text-center text-[13px] text-[#5C5E6B]">
          Baru pertama kali?{' '}
          <Link to="/register" className="font-semibold text-[#191A23] hover:underline">
            Daftar dengan email kampus atau pribadi
          </Link>
        </p>
      </div>
    </AuthSplitLayout>
  );
}
