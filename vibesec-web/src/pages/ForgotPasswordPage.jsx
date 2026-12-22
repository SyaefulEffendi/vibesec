import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  ArrowLeft,
  Check,
  Clock,
  LogOut,
  Mail,
  Monitor,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { AuthSplitLayout } from '../components/layout/AuthSplitLayout';
import { OtpErrorBanner } from '../components/auth/OtpErrorBanner';
import { OtpInputBoxes } from '../components/auth/OtpInputBoxes';
import {
  evaluatePasswordClient,
  PasswordInput,
  PasswordStrengthChecklist,
} from '../components/auth/PasswordStrengthField';
import { StepProgressBar } from '../components/auth/StepProgressBar';
import { Button } from '../components/ui/Button';
import { useAuth } from '../context/AuthContext';
import { apiClient } from '../services/apiClient';

function formatMMSS(totalSeconds) {
  const s = Math.max(0, Math.floor(totalSeconds));
  const mm = String(Math.floor(s / 60)).padStart(2, '0');
  const ss = String(s % 60).padStart(2, '0');
  return `${mm}:${ss}`;
}

function formatWibClock(isoString) {
  if (!isoString) return '15 menit ke depan';
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return '15 menit ke depan';
  const parts = new Intl.DateTimeFormat('id-ID', {
    timeZone: 'Asia/Jakarta',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).formatToParts(date);
  const hh = parts.find((p) => p.type === 'hour')?.value || '00';
  const mm = parts.find((p) => p.type === 'minute')?.value || '00';
  return `${hh}:${mm} WIB`;
}

export default function ForgotPasswordPage() {
  const { setAuthSession } = useAuth();
  const navigate = useNavigate();
  const stepHeadingRef = useRef(null);

  // Step 1..4 (4 = Figma 22b Reset Berhasil)
  const [step, setStep] = useState(1);

  // Step 1
  const [email, setEmail] = useState('');
  const [step1Error, setStep1Error] = useState('');

  // Step 2
  const [otpCode, setOtpCode] = useState('');
  const [expiresIn, setExpiresIn] = useState(300);
  const [cooldown, setCooldown] = useState(60);
  const [rateLimitWait, setRateLimitWait] = useState(0);
  const [otpError, setOtpError] = useState({ code: '', message: '' });

  // Step 3
  const [verifiedToken, setVerifiedToken] = useState('');
  const [verifiedExpiresAt, setVerifiedExpiresAt] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [revokeOtherSessions, setRevokeOtherSessions] = useState(true);
  const [step3Error, setStep3Error] = useState('');
  const [sameAsOldError, setSameAsOldError] = useState(false);

  // Step 4 (Success + 5s auto redirect)
  const [resetResult, setResetResult] = useState(null);
  const [redirectCountdown, setRedirectCountdown] = useState(5);

  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    stepHeadingRef.current?.focus();
  }, [step]);

  // Countdown Step 2
  useEffect(() => {
    if (step !== 2) return undefined;
    const timer = window.setInterval(() => {
      setExpiresIn((prev) => {
        if (prev <= 1) {
          setOtpError((curr) =>
            curr.code === 'OTP_MAX_ATTEMPTS' || curr.code === 'OTP_RATE_LIMITED'
              ? curr
              : {
                  code: 'OTP_EXPIRED',
                  message: 'Minta kode baru. Kode lama otomatis tidak bisa dipakai lagi.',
                }
          );
          return 0;
        }
        return prev - 1;
      });
      setCooldown((prev) => (prev > 0 ? prev - 1 : 0));
      setRateLimitWait((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [step]);

  // Auto-redirect 5 detik pada Step 4 (Figma 22b)
  useEffect(() => {
    if (step !== 4) return undefined;
    const timer = window.setInterval(() => {
      setRedirectCountdown((prev) => {
        if (prev <= 1) {
          window.clearInterval(timer);
          navigate('/dashboard', { replace: true });
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [step, navigate]);

  const normalizedEmail = email.trim().toLowerCase();

  async function requestResetCode({ moveToStep2 = true } = {}) {
    setSubmitting(true);
    setStep1Error('');
    setOtpError({ code: '', message: '' });

    try {
      const { data } = await apiClient.post('/auth/forgot-password', {
        email: normalizedEmail,
      });

      const payload = data?.data || {};
      setExpiresIn(payload.expiresInSeconds ?? 300);
      setCooldown(payload.cooldownSeconds ?? 60);
      setRateLimitWait(0);
      setOtpCode('');

      if (moveToStep2) {
        setStep(2);
      }
    } catch (err) {
      const errCode = err?.response?.data?.error || '';
      const errMsg =
        err?.response?.data?.message ||
        'Gagal memproses permintaan reset password. Pastikan vibesec-server aktif.';
      const retryAfter = err?.response?.data?.data?.retryAfterSeconds || 0;

      if (errCode === 'OTP_RATE_LIMITED' || errCode === 'OTP_IP_RATE_LIMITED') {
        setRateLimitWait(retryAfter || 900);
      } else if (errCode === 'OTP_COOLDOWN') {
        setCooldown(retryAfter || 60);
      }

      if (step === 1) {
        setStep1Error(errMsg);
      } else {
        setOtpError({ code: errCode || 'OTP_ERROR', message: errMsg });
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleStep1Submit(e) {
    e.preventDefault();
    setStep1Error('');
    if (!normalizedEmail) {
      setStep1Error('Masukkan alamat email akunmu.');
      return;
    }
    await requestResetCode({ moveToStep2: true });
  }

  async function handleStep2Submit(e) {
    e.preventDefault();

    if (otpError.code === 'OTP_EXPIRED' || otpError.code === 'OTP_MAX_ATTEMPTS') {
      if (cooldown === 0 && rateLimitWait === 0) {
        await requestResetCode({ moveToStep2: false });
      }
      return;
    }

    if (otpCode.length !== 6) {
      setOtpError({
        code: 'OTP_INVALID',
        message: 'Masukkan tepat 6 digit kode reset dari emailmu.',
      });
      return;
    }

    setSubmitting(true);
    setOtpError({ code: '', message: '' });

    try {
      const { data } = await apiClient.post('/auth/forgot-password/verify-otp', {
        email: normalizedEmail,
        otpCode,
      });
      const payload = data?.data || {};
      setVerifiedToken(payload.verifiedToken || '');
      setVerifiedExpiresAt(payload.verifiedExpiresAt || '');
      setStep(3);
    } catch (err) {
      const errCode = err?.response?.data?.error || 'OTP_INVALID';
      const errMsg =
        err?.response?.data?.message || 'Kode reset tidak cocok atau sudah tidak berlaku.';
      if (errCode === 'OTP_MAX_ATTEMPTS') {
        setOtpCode('');
      }
      setOtpError({ code: errCode, message: errMsg });
    } finally {
      setSubmitting(false);
    }
  }

  async function handleStep3Submit(e) {
    e.preventDefault();
    setStep3Error('');
    setSameAsOldError(false);

    const evalPwd = evaluatePasswordClient(newPassword);
    if (!evalPwd.valid) {
      setStep3Error(
        'Password baru harus minimal 8 karakter dengan kombinasi huruf besar, huruf kecil, dan angka.'
      );
      return;
    }

    if (newPassword !== confirmPassword) {
      setStep3Error('Ulangi password baru tidak cocok.');
      return;
    }

    setSubmitting(true);
    try {
      const { data } = await apiClient.post('/auth/forgot-password/reset', {
        email: normalizedEmail,
        verifiedToken,
        newPassword,
        confirmPassword,
        revokeOtherSessions,
      });

      const payload = data?.data || {};
      if (data?.success && payload.token) {
        setAuthSession({
          token: payload.token,
          user: payload.user,
          quota: payload.quota,
          activeScanSession: null,
        });
        setResetResult(payload);
        setRedirectCountdown(5);
        setStep(4);
      }
    } catch (err) {
      const errCode = err?.response?.data?.error;
      const errMsg =
        err?.response?.data?.message || 'Gagal menyimpan password baru. Silakan coba lagi.';
      if (errCode === 'SAME_AS_OLD_PASSWORD') {
        setSameAsOldError(true);
      }
      setStep3Error(errMsg);
    } finally {
      setSubmitting(false);
    }
  }

  const isOtpLockedOut =
    otpError.code === 'OTP_EXPIRED' || otpError.code === 'OTP_MAX_ATTEMPTS';
  const isOtpRateLimited =
    rateLimitWait > 0 ||
    otpError.code === 'OTP_RATE_LIMITED' ||
    otpError.code === 'OTP_IP_RATE_LIMITED';

  let rightPanel = null;
  if (step === 1) {
    rightPanel = (
      <div className="space-y-8">
        <div className="space-y-2.5">
          <h2 className="text-[32px] font-bold leading-[1.12] tracking-[-0.025em] text-white sm:text-[38px]">
            Kami kirim kode, bukan link.
          </h2>
          <p className="text-[14px] leading-[1.6] text-[#9A9CA8]">
            Kode berlaku 5 menit dan hanya bisa dipakai sekali, sama seperti saat mendaftar.
          </p>
        </div>

        <ul className="space-y-5">
          <li className="flex items-start gap-3.5">
            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] bg-[#22232E] text-[#B9FF66]">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            </span>
            <div>
              <p className="text-[14.5px] font-semibold text-white">Akun tidak bisa ditebak</p>
              <p className="text-[13px] leading-relaxed text-[#9A9CA8]">
                Pesan setelah tombol ditekan selalu sama, terdaftar atau tidak emailnya.
              </p>
            </div>
          </li>

          <li className="flex items-start gap-3.5">
            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] bg-[#22232E] text-[#B9FF66]">
              <Clock className="h-4 w-4" aria-hidden="true" />
            </span>
            <div>
              <p className="text-[14.5px] font-semibold text-white">Maksimal 3 kode per 15 menit</p>
              <p className="text-[13px] leading-relaxed text-[#9A9CA8]">
                Jeda 60 detik di antara permintaan untuk mencegah spam.
              </p>
            </div>
          </li>

          <li className="flex items-start gap-3.5">
            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] bg-[#22232E] text-[#B9FF66]">
              <LogOut className="h-4 w-4" aria-hidden="true" />
            </span>
            <div>
              <p className="text-[14.5px] font-semibold text-white">Perangkat lain ikut keluar</p>
              <p className="text-[13px] leading-relaxed text-[#9A9CA8]">
                Setelah password diganti, sesi login di perangkat lain dicabut.
              </p>
            </div>
          </li>
        </ul>
      </div>
    );
  } else if (step === 2) {
    rightPanel = (
      <div className="space-y-7">
        <div className="space-y-2.5">
          <h2 className="text-[32px] font-bold leading-[1.12] tracking-[-0.025em] text-white sm:text-[36px]">
            Satu kode, satu kali pakai.
          </h2>
          <p className="text-[14px] leading-[1.6] text-[#9A9CA8]">
            Setelah dipakai untuk membuat password baru, kode ini langsung hangus walaupun belum
            lewat 5 menit.
          </p>
        </div>

        {/* Email preview card persis Figma 21 */}
        <div className="rounded-[16px] border-2 border-[#B9FF66] bg-white p-5 text-[#191A23]">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <img
                src="/brand/logo-emblem.png"
                alt=""
                className="h-8 w-8 shrink-0 object-contain"
              />
              <div className="leading-tight">
                <p className="text-[13px] font-bold text-[#191A23]">VibeSec</p>
                <p className="text-[11px] text-[#5C5E6B]">VibeSec Security Mail</p>
              </div>
            </div>
            <span className="font-mono text-[11px] text-[#9A9CA8]">Baru saja</span>
          </div>

          <p className="mt-3.5 text-[13.5px] font-bold text-[#191A23]">
            Kode reset password VibeSec: 731506
          </p>

          <div className="mt-2.5 flex gap-1.5" aria-hidden="true">
            {['7', '3', '1', '5', '0', '6'].map((d, idx) => (
              <span
                key={idx}
                className="flex h-9 w-8 items-center justify-center rounded-[7px] border-[1.5px] border-[#191A23] bg-[#B9FF66] font-mono text-[15px] font-bold text-[#191A23]"
              >
                {d}
              </span>
            ))}
          </div>

          <p className="mt-2.5 text-[11.5px] text-[#5C5E6B]">
            Bukan kamu yang meminta? Abaikan email ini, password lama tetap berlaku.
          </p>
        </div>
      </div>
    );
  } else {
    rightPanel = (
      <div className="space-y-8">
        <h2 className="text-[32px] font-bold leading-[1.12] tracking-[-0.025em] text-white sm:text-[36px]">
          Yang terjadi setelah kamu menyimpan.
        </h2>

        <ol className="space-y-5">
          <li className="flex items-start gap-4">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[#3C3E4F] bg-[#22232E] text-[13px] font-bold text-[#B9FF66]">
              1
            </span>
            <div>
              <p className="text-[15px] font-semibold text-white">Password di-hash ulang</p>
              <p className="text-[13px] leading-relaxed text-[#9A9CA8]">
                Disimpan dengan bcrypt. Kode reset langsung hangus.
              </p>
            </div>
          </li>

          <li className="flex items-start gap-4">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[#3C3E4F] bg-[#22232E] text-[13px] font-bold text-[#B9FF66]">
              2
            </span>
            <div>
              <p className="text-[15px] font-semibold text-white">Sesi lain dicabut</p>
              <p className="text-[13px] leading-relaxed text-[#9A9CA8]">
                Token JWT di perangkat lain tidak berlaku lagi.
              </p>
            </div>
          </li>

          <li className="flex items-start gap-4">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[#3C3E4F] bg-[#22232E] text-[13px] font-bold text-[#B9FF66]">
              3
            </span>
            <div>
              <p className="text-[15px] font-semibold text-white">Kamu langsung masuk</p>
              <p className="text-[13px] leading-relaxed text-[#9A9CA8]">
                Dashboard terbuka, kuota dan riwayat audit tetap utuh.
              </p>
            </div>
          </li>
        </ol>
      </div>
    );
  }

  return (
    <AuthSplitLayout
      topRight={
        <span>
          Ingat password?{' '}
          <Link to="/login" className="font-semibold text-[#191A23] hover:underline">
            Masuk
          </Link>
        </span>
      }
      footerNote="Reset password memakai kode sekali pakai. Tidak ada link di email yang bisa disalahgunakan."
      rightPanel={rightPanel}
    >
      {/* STEP 1 — Lupa password (Figma 20) */}
      {step === 1 && (
        <div className="space-y-5">
          <Link
            to="/login"
            className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-[#191A23] hover:underline"
          >
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Kembali ke halaman masuk</span>
          </Link>

          <StepProgressBar currentStep={1} totalSteps={3} label="email akun" />

          <div className="space-y-1.5">
            <h1
              ref={stepHeadingRef}
              tabIndex={-1}
              className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23]"
            >
              Lupa password?
            </h1>
            <p className="text-[13.5px] leading-relaxed text-[#5C5E6B]">
              Masukkan email akunmu. Kalau email itu terdaftar, kami mengirim kode 6 digit untuk
              membuat password baru.
            </p>
          </div>

          {step1Error && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-[12px] border-[1.5px] border-[#191A23] bg-[#FFF2F2] px-3.5 py-3 text-[13px] text-[#191A23]"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#FE6B6B]" aria-hidden="true" />
              <span>{step1Error}</span>
            </div>
          )}

          <form onSubmit={handleStep1Submit} className="space-y-4" noValidate>
            <div className="space-y-1.5">
              <label htmlFor="forgot-email" className="block text-[13px] font-semibold text-[#191A23]">
                Email
              </label>
              <div className="relative flex items-center">
                <Mail
                  className="pointer-events-none absolute left-3.5 h-4 w-4 text-[#5C5E6B]"
                  aria-hidden="true"
                />
                <input
                  id="forgot-email"
                  name="email"
                  type="email"
                  value={email}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    if (step1Error) setStep1Error('');
                  }}
                  placeholder="syaeful@student.id"
                  autoComplete="username"
                  spellCheck={false}
                  enterKeyHint="done"
                  aria-describedby="forgot-email-hint"
                  required
                  className="min-h-[48px] w-full rounded-[12px] border-2 border-[#191A23] bg-white py-3 pl-10 pr-4 text-[15px] text-[#191A23] placeholder:text-[#9A9CA8] focus:shadow-[3px_3px_0px_0px_#B9FF66]"
                />
              </div>
              <p id="forgot-email-hint" className="text-[12px] text-[#5C5E6B]">
                Gunakan email yang sama dengan saat mendaftar.
              </p>
            </div>

            <Button
              type="submit"
              variant="primary"
              disabled={submitting}
              className="w-full justify-center"
            >
              <span>{submitting ? 'Mengirim kode reset...' : 'Kirim kode reset'}</span>
            </Button>
          </form>

          <p className="flex items-start gap-2 text-[12px] leading-relaxed text-[#5C5E6B]">
            <Mail className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#5C5E6B]" aria-hidden="true" />
            <span>
              Tidak punya akses ke email itu lagi? Hubungi admin VibeSec dari email kampus.
            </span>
          </p>
        </div>
      )}

      {/* STEP 2 — Verifikasi kode reset (Figma 21) */}
      {step === 2 && (
        <div className="space-y-5">
          <button
            type="button"
            onClick={() => {
              setStep(1);
              setOtpError({ code: '', message: '' });
            }}
            className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-[#191A23] hover:underline cursor-pointer"
          >
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Ganti email</span>
          </button>

          <StepProgressBar currentStep={2} totalSteps={3} label="kode reset" />

          <div
            role="status"
            className="flex items-start gap-2 rounded-[12px] border-[1.5px] border-[#191A23] bg-[#B9FF66]/45 px-3.5 py-2.5 text-[12.5px] leading-snug text-[#191A23]"
          >
            <Check className="mt-0.5 h-4 w-4 shrink-0 stroke-[2.5]" aria-hidden="true" />
            <span>
              Kalau <strong>{normalizedEmail}</strong> terdaftar, kode sudah dikirim ke sana.
            </span>
          </div>

          <div className="space-y-1.5">
            <h1
              ref={stepHeadingRef}
              tabIndex={-1}
              className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23]"
            >
              Masukkan kode reset
            </h1>
            <p className="text-[13.5px] leading-relaxed text-[#5C5E6B]">
              Kode ada di email berjudul &ldquo;Kode reset password VibeSec&rdquo;.
            </p>
          </div>

          <form onSubmit={handleStep2Submit} className="space-y-4" noValidate>
            <OtpInputBoxes
              value={otpCode}
              onChange={(val) => {
                setOtpCode(val);
                if (otpError.code === 'OTP_INVALID') {
                  setOtpError({ code: '', message: '' });
                }
              }}
              label="Kode reset 6 digit"
              disabled={isOtpRateLimited || otpError.code === 'OTP_EXPIRED'}
              isMuted={isOtpRateLimited || otpError.code === 'OTP_EXPIRED'}
              hasError={otpError.code === 'OTP_INVALID' || otpError.code === 'OTP_MAX_ATTEMPTS'}
              describedBy={otpError.message ? 'reset-otp-error' : undefined}
            />

            <OtpErrorBanner id="reset-otp-error" code={otpError.code} message={otpError.message} />

            {!isOtpRateLimited && (
              <div className="flex flex-wrap items-center justify-between gap-2 text-[12.5px]">
                <span className="inline-flex items-center gap-1.5 font-mono text-[#191A23]">
                  <Clock className="h-3.5 w-3.5 text-[#5C5E6B]" aria-hidden="true" />
                  <span>Berlaku {formatMMSS(expiresIn)}</span>
                </span>

                {cooldown > 0 ? (
                  <span className="inline-flex items-center gap-1.5 text-[#9A9CA8]">
                    <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Kirim ulang dalam 0:{String(cooldown).padStart(2, '0')}</span>
                  </span>
                ) : (
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={() => requestResetCode({ moveToStep2: false })}
                    className="inline-flex items-center gap-1.5 font-semibold text-[#191A23] hover:underline cursor-pointer disabled:opacity-50"
                  >
                    <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Kirim ulang kode</span>
                  </button>
                )}
              </div>
            )}

            {isOtpRateLimited ? (
              <button
                type="button"
                disabled
                className="min-h-[48px] w-full rounded-[12px] bg-[#B0B2BC] px-5 py-3.5 text-[15px] font-semibold text-white cursor-not-allowed"
              >
                Tersedia lagi dalam {formatMMSS(rateLimitWait)}
              </button>
            ) : isOtpLockedOut ? (
              <Button
                type="submit"
                variant="primary"
                disabled={submitting || cooldown > 0}
                className="w-full justify-center"
              >
                <span>
                  {submitting
                    ? 'Mengirim kode baru...'
                    : cooldown > 0
                      ? `Kirim kode baru (tunggu ${cooldown} dtk)`
                      : 'Kirim kode baru'}
                </span>
              </Button>
            ) : (
              <Button
                type="submit"
                variant="primary"
                disabled={submitting || otpCode.length !== 6}
                className={`w-full justify-center ${
                  otpCode.length !== 6 ? '!bg-[#B0B2BC] !shadow-none hover:translate-x-0 hover:translate-y-0' : ''
                }`}
              >
                <span>{submitting ? 'Memeriksa kode...' : 'Lanjut buat password baru'}</span>
              </Button>
            )}
          </form>
        </div>
      )}

      {/* STEP 3 — Buat password baru (Figma 22) */}
      {step === 3 && (
        <div className="space-y-5">
          <StepProgressBar currentStep={3} totalSteps={3} label="password baru" />

          <div className="inline-flex items-center gap-1.5 rounded-full border-[1.5px] border-[#191A23] bg-[#B9FF66] px-3 py-1 text-[12px] font-semibold text-[#191A23]">
            <Check className="h-3.5 w-3.5 stroke-[3]" aria-hidden="true" />
            <span>Kode reset valid sampai {formatWibClock(verifiedExpiresAt)}</span>
          </div>

          <div className="space-y-1.5">
            <h1
              ref={stepHeadingRef}
              tabIndex={-1}
              className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23]"
            >
              Buat password baru
            </h1>
            <p className="text-[13.5px] leading-relaxed text-[#5C5E6B]">
              Password lama tidak bisa dipakai lagi setelah kamu menyimpan.
            </p>
          </div>

          {step3Error && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-[12px] border-[1.5px] border-[#191A23] bg-[#FFF2F2] px-3.5 py-3 text-[13px] text-[#191A23]"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#FE6B6B]" aria-hidden="true" />
              <span>{step3Error}</span>
            </div>
          )}

          <form onSubmit={handleStep3Submit} className="space-y-4" noValidate>
            <PasswordInput
              id="reset-new-password"
              name="newPassword"
              label="Password baru"
              value={newPassword}
              onChange={(e) => {
                setNewPassword(e.target.value);
                if (step3Error) setStep3Error('');
                if (sameAsOldError) setSameAsOldError(false);
              }}
              placeholder="Kampus#Vibe2026"
              autoComplete="new-password"
              enterKeyHint="next"
              hasError={sameAsOldError}
            />

            <PasswordStrengthChecklist
              password={newPassword}
              mode="reset"
              sameAsOldError={sameAsOldError}
            />

            <PasswordInput
              id="reset-confirm-password"
              name="confirmPassword"
              label="Ulangi password baru"
              value={confirmPassword}
              onChange={(e) => {
                setConfirmPassword(e.target.value);
                if (step3Error) setStep3Error('');
              }}
              placeholder="••••••••••••••"
              autoComplete="new-password"
              enterKeyHint="done"
              hasError={Boolean(confirmPassword && newPassword !== confirmPassword)}
            />

            <label className="flex cursor-pointer items-start gap-3 rounded-[12px] bg-[#F6F6F8] p-3.5">
              <input
                type="checkbox"
                name="revokeOtherSessions"
                checked={revokeOtherSessions}
                onChange={(e) => setRevokeOtherSessions(e.target.checked)}
                className="mt-0.5 h-4 w-4 shrink-0 rounded-[4px] border-2 border-[#191A23] accent-[#191A23]"
              />
              <span className="space-y-0.5">
                <span className="block text-[13px] font-semibold text-[#191A23]">
                  Keluarkan semua perangkat lain
                </span>
                <span className="block text-[12px] leading-snug text-[#5C5E6B]">
                  Disarankan kalau kamu curiga ada orang lain yang memakai akunmu.
                </span>
              </span>
            </label>

            <Button
              type="submit"
              variant="primary"
              disabled={submitting}
              className="w-full justify-center"
            >
              <span>{submitting ? 'Menyimpan password baru...' : 'Simpan password baru'}</span>
            </Button>
          </form>
        </div>
      )}

      {/* STEP 4 — Password berhasil diganti (Figma 22b) */}
      {step === 4 && (
        <div className="space-y-6">
          <div className="flex h-14 w-14 items-center justify-center rounded-full border-2 border-[#191A23] bg-[#B9FF66]">
            <Check className="h-7 w-7 stroke-[2.5] text-[#191A23]" aria-hidden="true" />
          </div>

          <div className="space-y-2">
            <h1
              ref={stepHeadingRef}
              tabIndex={-1}
              className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23]"
            >
              Password berhasil diganti
            </h1>
            <p className="text-[13.5px] leading-relaxed text-[#5C5E6B]">
              Kamu sudah masuk sebagai <strong className="text-[#191A23]">{normalizedEmail}</strong>.{' '}
              {resetResult?.revokedOtherSessions
                ? 'Seluruh sesi login di perangkat lain sudah dicabut.'
                : 'Sesi aktifmu telah diperbarui.'}
            </p>
          </div>

          <div className="space-y-2.5 rounded-[14px] bg-[#F6F6F8] p-4 text-[13px]">
            <div className="flex items-start gap-2.5">
              <Monitor className="mt-0.5 h-4 w-4 shrink-0 text-[#191A23]" aria-hidden="true" />
              <div>
                <p className="font-semibold text-[#191A23]">
                  {resetResult?.deviceLabel || 'Perangkat saat ini'}
                </p>
                <p className="text-[12px] text-[#5C5E6B]">Sesi aktif baru diterbitkan</p>
              </div>
            </div>
            {resetResult?.revokedOtherSessions && (
              <div className="flex items-start gap-2.5 border-t border-[#E4E5EC] pt-2.5">
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[#191A23]" aria-hidden="true" />
                <div>
                  <p className="font-semibold text-[#191A23]">Token JWT lama dicabut</p>
                  <p className="text-[12px] text-[#5C5E6B]">
                    Email pemberitahuan keamanan telah dikirim ke {normalizedEmail}.
                  </p>
                </div>
              </div>
            )}
          </div>

          <div className="space-y-2.5">
            <Button
              type="button"
              variant="primary"
              onClick={() => navigate('/dashboard', { replace: true })}
              className="w-full justify-center"
            >
              <span>Buka dashboard</span>
            </Button>
            <p className="text-center text-[12px] text-[#5C5E6B]" role="status">
              Dashboard terbuka otomatis dalam {redirectCountdown} detik.
            </p>
          </div>
        </div>
      )}
    </AuthSplitLayout>
  );
}
