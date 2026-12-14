import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  ArrowLeft,
  Check,
  Clock,
  Mail,
  RefreshCw,
  User,
  Zap,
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

export default function RegisterOtpPage() {
  const { setAuthSession } = useAuth();
  const navigate = useNavigate();
  const stepHeadingRef = useRef(null);

  // Step 1..3
  const [step, setStep] = useState(1);

  // Step 1 state
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [agreedLocalOnly, setAgreedLocalOnly] = useState(false);
  const [step1Error, setStep1Error] = useState('');

  // Step 2 state
  const [otpCode, setOtpCode] = useState('');
  const [expiresIn, setExpiresIn] = useState(300);
  const [cooldown, setCooldown] = useState(60);
  const [rateLimitWait, setRateLimitWait] = useState(0);
  const [requestsUsed, setRequestsUsed] = useState(1);
  const [wrongAttempts, setWrongAttempts] = useState(0);
  const [otpError, setOtpError] = useState({ code: '', message: '' });
  const [deliveryMode, setDeliveryMode] = useState('smtp');

  // Step 3 state
  const [verifiedToken, setVerifiedToken] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [step3Error, setStep3Error] = useState('');

  const [submitting, setSubmitting] = useState(false);

  // Pindahkan fokus ke judul langkah saat berpindah step (aksesibilitas multi-page form)
  useEffect(() => {
    stepHeadingRef.current?.focus();
  }, [step]);

  // Hitung mundur timer OTP, cooldown kirim ulang, dan rate-limit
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
                  message:
                    'Minta kode baru. Kode lama otomatis tidak bisa dipakai lagi.',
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

  async function requestOtp({ moveToStep2 = true } = {}) {
    setSubmitting(true);
    setStep1Error('');
    setOtpError({ code: '', message: '' });

    try {
      const { data } = await apiClient.post('/auth/register/request-otp', {
        fullName: fullName.trim(),
        email: email.trim().toLowerCase(),
        agreedLocalOnly,
      });

      const payload = data?.data || {};
      setExpiresIn(payload.expiresInSeconds ?? 300);
      setCooldown(payload.cooldownSeconds ?? 60);
      setRateLimitWait(0);
      setRequestsUsed(payload.requestsUsedInWindow ?? 1);
      setWrongAttempts(0);
      setOtpCode('');
      setDeliveryMode(payload.deliveryMode || 'smtp');

      if (moveToStep2) {
        setStep(2);
      }
    } catch (err) {
      const errCode = err?.response?.data?.error || '';
      const errMsg =
        err?.response?.data?.message ||
        'Gagal mengirim kode verifikasi. Pastikan vibesec-server aktif.';
      const retryAfter = err?.response?.data?.data?.retryAfterSeconds || 0;

      if (step === 1 && errCode !== 'OTP_RATE_LIMITED') {
        setStep1Error(errMsg);
      } else {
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
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleStep1Submit(e) {
    e.preventDefault();
    setStep1Error('');

    if (fullName.trim().length < 2) {
      setStep1Error('Nama lengkap wajib diisi minimal 2 karakter.');
      return;
    }
    if (!email.trim()) {
      setStep1Error('Alamat email aktif wajib diisi.');
      return;
    }
    if (!agreedLocalOnly) {
      setStep1Error(
        'Centang pernyataan etika bahwa kamu hanya akan menguji aplikasi lokal milikmu sendiri.'
      );
      return;
    }

    await requestOtp({ moveToStep2: true });
  }

  async function handleStep2Submit(e) {
    e.preventDefault();

    // Pada state kedaluwarsa / dibatalkan (Figma 09b), tombol utama langsung meminta kode baru
    if (otpError.code === 'OTP_EXPIRED' || otpError.code === 'OTP_MAX_ATTEMPTS') {
      if (cooldown === 0 && rateLimitWait === 0) {
        await requestOtp({ moveToStep2: false });
      }
      return;
    }

    if (otpCode.length !== 6) {
      setOtpError({
        code: 'OTP_INVALID',
        message: 'Masukkan tepat 6 digit kode verifikasi dari emailmu.',
      });
      return;
    }

    setSubmitting(true);
    setOtpError({ code: '', message: '' });

    try {
      const { data } = await apiClient.post('/auth/register/verify-otp', {
        email: email.trim().toLowerCase(),
        otpCode,
      });

      const payload = data?.data || {};
      setVerifiedToken(payload.verifiedToken || '');
      setStep(3);
    } catch (err) {
      const errCode = err?.response?.data?.error || 'OTP_INVALID';
      const errMsg =
        err?.response?.data?.message || 'Kode verifikasi gagal diproses.';
      const errData = err?.response?.data?.data || {};

      if (typeof errData.attemptCount === 'number') {
        setWrongAttempts(errData.attemptCount);
      }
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

    const evalPwd = evaluatePasswordClient(password);
    if (!evalPwd.valid) {
      setStep3Error(
        'Password harus minimal 8 karakter dengan kombinasi huruf besar, huruf kecil, dan angka.'
      );
      return;
    }

    if (password !== confirmPassword) {
      setStep3Error('Ulangi password tidak cocok dengan password yang kamu ketik.');
      return;
    }

    setSubmitting(true);
    try {
      const { data } = await apiClient.post('/auth/register/complete', {
        email: email.trim().toLowerCase(),
        verifiedToken,
        password,
        confirmPassword,
      });

      if (data?.success && data?.data?.token) {
        setAuthSession({
          token: data.data.token,
          user: data.data.user,
          quota: data.data.quota,
          activeScanSession: null,
        });
        navigate('/dashboard', { replace: true });
      }
    } catch (err) {
      setStep3Error(
        err?.response?.data?.message || 'Gagal mengaktifkan akun. Silakan coba lagi.'
      );
    } finally {
      setSubmitting(false);
    }
  }

  const normalizedEmail = email.trim().toLowerCase();
  const isOtpLockedOut =
    otpError.code === 'OTP_EXPIRED' || otpError.code === 'OTP_MAX_ATTEMPTS';
  const isOtpRateLimited =
    rateLimitWait > 0 ||
    otpError.code === 'OTP_RATE_LIMITED' ||
    otpError.code === 'OTP_IP_RATE_LIMITED';

  // Panel kanan dinamis sesuai Figma 08, 09, 10
  let rightPanel = null;
  if (step === 1) {
    rightPanel = (
      <div className="space-y-8">
        <h2 className="text-[32px] font-bold leading-[1.12] tracking-[-0.025em] text-white sm:text-[38px]">
          Tiga langkah, kurang dari dua menit.
        </h2>

        <ol className="space-y-5">
          <li className="flex items-start gap-4">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-white text-[13px] font-bold text-[#191A23]">
              1
            </span>
            <div className="space-y-0.5">
              <p className="text-[15px] font-semibold text-white">Isi nama dan email</p>
              <p className="text-[13px] leading-relaxed text-[#9A9CA8]">
                Email dipakai untuk login dan menerima kode verifikasi.
              </p>
            </div>
          </li>
          <li className="flex items-start gap-4">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[#3C3E4F] bg-[#22232E] text-[13px] font-bold text-[#9A9CA8]">
              2
            </span>
            <div className="space-y-0.5">
              <p className="text-[15px] font-semibold text-[#D9DAE0]">Masukkan kode 6 digit</p>
              <p className="text-[13px] leading-relaxed text-[#9A9CA8]">
                Kode dari email berlaku 5 menit. Ini mencegah bot membuat akun palsu.
              </p>
            </div>
          </li>
          <li className="flex items-start gap-4">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[#3C3E4F] bg-[#22232E] text-[13px] font-bold text-[#9A9CA8]">
              3
            </span>
            <div className="space-y-0.5">
              <p className="text-[15px] font-semibold text-[#D9DAE0]">Buat password</p>
              <p className="text-[13px] leading-relaxed text-[#9A9CA8]">
                Setelah itu akun aktif dan kamu bisa langsung audit.
              </p>
            </div>
          </li>
        </ol>

        <div className="flex items-start gap-3 rounded-[14px] border border-[#323442] bg-[#22232E] p-4">
          <Zap className="mt-0.5 h-4 w-4 shrink-0 text-[#B9FF66]" aria-hidden="true" />
          <p className="text-[13px] leading-relaxed text-[#D9DAE0]">
            Akun baru mendapat <strong>5 audit per hari</strong>. Kuota kembali penuh setiap pukul
            00:00 WIB.
          </p>
        </div>
      </div>
    );
  } else if (step === 2) {
    rightPanel = (
      <div className="space-y-7">
        <div className="space-y-2.5">
          <h2 className="text-[32px] font-bold leading-[1.12] tracking-[-0.025em] text-white sm:text-[36px]">
            Kodenya baru saja dikirim.
          </h2>
          <p className="text-[14px] leading-[1.6] text-[#9A9CA8]">
            Subjek email memuat kodenya langsung, jadi kamu bisa menyalinnya dari notifikasi tanpa
            membuka email.
          </p>
        </div>

        {/* Email preview mockup card persis Figma 09 */}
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
                <p className="text-[11px] text-[#5C5E6B]">no-reply@vibesec.id</p>
              </div>
            </div>
            <span className="font-mono text-[11px] text-[#9A9CA8]">Baru saja</span>
          </div>

          <p className="mt-3.5 text-[13.5px] font-bold text-[#191A23]">
            482913 adalah kode verifikasi VibeSec kamu
          </p>

          <div className="mt-2.5 flex gap-1.5" aria-hidden="true">
            {['4', '8', '2', '9', '1', '3'].map((d, idx) => (
              <span
                key={idx}
                className="flex h-9 w-8 items-center justify-center rounded-[7px] border-[1.5px] border-[#191A23] bg-[#B9FF66] font-mono text-[15px] font-bold text-[#191A23]"
              >
                {d}
              </span>
            ))}
          </div>

          <p className="mt-2.5 text-[11.5px] text-[#5C5E6B]">
            Berlaku 5 menit sejak permintaan dikirim.
          </p>
        </div>

        {/* Live rate limit & wrong-attempt meters persis Figma 09 */}
        <div className="space-y-4">
          <div className="space-y-2">
            <div className="flex items-center justify-between text-[12px]">
              <span className="text-[#D9DAE0]">Kode yang sudah diminta (15 menit terakhir)</span>
              <span className="font-mono font-bold text-[#B9FF66]">{requestsUsed} dari 3</span>
            </div>
            <div className="grid grid-cols-3 gap-1.5">
              {[1, 2, 3].map((n) => (
                <span
                  key={n}
                  className={`h-1.5 rounded-full ${
                    n <= requestsUsed ? 'bg-[#B9FF66]' : 'bg-[#2E303D]'
                  }`}
                />
              ))}
            </div>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between text-[12px]">
              <span className="text-[#D9DAE0]">Kode salah dimasukkan</span>
              <span className="font-mono font-bold text-[#FE6B6B]">{wrongAttempts} dari 5</span>
            </div>
            <div className="grid grid-cols-5 gap-1.5">
              {[1, 2, 3, 4, 5].map((n) => (
                <span
                  key={n}
                  className={`h-1.5 rounded-full ${
                    n <= wrongAttempts ? 'bg-[#FE6B6B]' : 'bg-[#2E303D]'
                  }`}
                />
              ))}
            </div>
          </div>
        </div>

        {deliveryMode === 'dev-preview-file' && (
          <p className="rounded-[10px] border border-[#323442] bg-[#22232E] px-3.5 py-2.5 font-mono text-[11px] leading-relaxed text-[#B9FF66]">
            Mode dev lokal (SMTP kosong): buka{' '}
            <span className="text-white">vibesec-server/logs/last-email-preview.html</span> untuk
            melihat kode OTP 6 digitmu.
          </p>
        )}
      </div>
    );
  } else {
    rightPanel = (
      <div className="space-y-8">
        <h2 className="text-[32px] font-bold leading-[1.12] tracking-[-0.025em] text-white sm:text-[36px]">
          Setelah akun aktif, audit pertamamu tinggal tiga langkah.
        </h2>

        <ol className="space-y-5">
          <li className="flex items-start gap-4">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[#3C3E4F] bg-[#22232E] text-[13px] font-bold text-[#B9FF66]">
              1
            </span>
            <div className="space-y-2">
              <p className="text-[15px] font-semibold text-white">
                Nyalakan aplikasimu di localhost
              </p>
              <code className="inline-block rounded-[8px] bg-[#262835] px-3 py-1.5 font-mono text-[12px] text-[#B9FF66]">
                npm run dev → http://localhost:3000
              </code>
            </div>
          </li>

          <li className="flex items-start gap-4">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[#3C3E4F] bg-[#22232E] text-[13px] font-bold text-[#B9FF66]">
              2
            </span>
            <div className="space-y-1">
              <p className="text-[15px] font-semibold text-white">
                Masukkan URL di dashboard VibeSec
              </p>
              <p className="text-[13px] leading-relaxed text-[#9A9CA8]">
                Server mengecek bahwa alamatnya localhost atau 127.0.0.1.
              </p>
            </div>
          </li>

          <li className="flex items-start gap-4">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[#3C3E4F] bg-[#22232E] text-[13px] font-bold text-[#B9FF66]">
              3
            </span>
            <div className="space-y-2">
              <p className="text-[15px] font-semibold text-white">
                Jalankan local agent di terminal
              </p>
              <code className="inline-block rounded-[8px] bg-[#262835] px-3 py-1.5 font-mono text-[12px] text-[#B9FF66]">
                npx vibesec-agent --token VS-7741-K9P
              </code>
            </div>
          </li>
        </ol>
      </div>
    );
  }

  return (
    <AuthSplitLayout
      topRight={
        step === 1 ? (
          <span>
            Sudah punya akun?{' '}
            <Link to="/login" className="font-semibold text-[#191A23] hover:underline">
              Masuk
            </Link>
          </span>
        ) : (
          <span>
            Butuh bantuan?{' '}
            <a
              href="mailto:admin@vibesec.id"
              className="font-semibold text-[#191A23] hover:underline"
            >
              Hubungi admin
            </a>
          </span>
        )
      }
      footerNote={
        step === 3
          ? 'Password di-hash dengan bcrypt sebelum disimpan. Tim VibeSec tidak bisa melihatnya.'
          : 'Kode OTP hanya disimpan sebagai hash SHA-256 dan tidak pernah dicetak di log server.'
      }
      rightPanel={rightPanel}
    >
      {/* STEP 1 — Data Akun (Figma 08) */}
      {step === 1 && (
        <div className="space-y-6">
          <StepProgressBar currentStep={1} totalSteps={3} label="data akun" />

          <div className="space-y-1.5">
            <h1
              ref={stepHeadingRef}
              tabIndex={-1}
              className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23]"
            >
              Buat akun VibeSec
            </h1>
            <p className="text-[13.5px] leading-relaxed text-[#5C5E6B]">
              Gratis untuk mahasiswa dan developer. Kamu cukup punya email aktif.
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
              <label htmlFor="reg-name" className="block text-[13px] font-semibold text-[#191A23]">
                Nama lengkap
              </label>
              <div className="relative flex items-center">
                <User
                  className="pointer-events-none absolute left-3.5 h-4 w-4 text-[#5C5E6B]"
                  aria-hidden="true"
                />
                <input
                  id="reg-name"
                  name="fullName"
                  type="text"
                  value={fullName}
                  onChange={(e) => {
                    setFullName(e.target.value);
                    if (step1Error) setStep1Error('');
                  }}
                  placeholder="Syaeful Effendi"
                  autoComplete="name"
                  enterKeyHint="next"
                  required
                  className="min-h-[48px] w-full rounded-[12px] border-2 border-[#191A23] bg-white py-3 pl-10 pr-4 text-[15px] text-[#191A23] placeholder:text-[#9A9CA8] focus:shadow-[3px_3px_0px_0px_#B9FF66]"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="reg-email" className="block text-[13px] font-semibold text-[#191A23]">
                Email
              </label>
              <div className="relative flex items-center">
                <Mail
                  className="pointer-events-none absolute left-3.5 h-4 w-4 text-[#5C5E6B]"
                  aria-hidden="true"
                />
                <input
                  id="reg-email"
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
                  aria-describedby="reg-email-hint"
                  required
                  className="min-h-[48px] w-full rounded-[12px] border-2 border-[#191A23] bg-white py-3 pl-10 pr-4 text-[15px] text-[#191A23] placeholder:text-[#9A9CA8] focus:shadow-[3px_3px_0px_0px_#B9FF66]"
                />
              </div>
              <p id="reg-email-hint" className="text-[12px] text-[#5C5E6B]">
                Kode 6 digit akan dikirim ke alamat ini dan berlaku 5 menit.
              </p>
            </div>

            <label className="flex cursor-pointer items-start gap-2.5 pt-1 text-[13px] leading-snug text-[#191A23]">
              <input
                type="checkbox"
                name="agreedLocalOnly"
                checked={agreedLocalOnly}
                onChange={(e) => {
                  setAgreedLocalOnly(e.target.checked);
                  if (step1Error) setStep1Error('');
                }}
                className="mt-0.5 h-4 w-4 shrink-0 rounded-[4px] border-2 border-[#191A23] accent-[#191A23]"
              />
              <span>
                Saya hanya akan menguji aplikasi milik saya sendiri yang berjalan di localhost.
              </span>
            </label>

            <Button
              type="submit"
              variant="primary"
              disabled={submitting}
              className="mt-2 w-full justify-center"
            >
              <span>{submitting ? 'Mengirim kode OTP...' : 'Kirim kode verifikasi'}</span>
            </Button>
          </form>

          <p className="text-center text-[13px] text-[#5C5E6B]">
            Sudah punya akun?{' '}
            <Link to="/login" className="font-semibold text-[#191A23] hover:underline">
              Masuk
            </Link>
          </p>
        </div>
      )}

      {/* STEP 2 — Verifikasi OTP + 4 Error States (Figma 09 & 09b) */}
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

          <StepProgressBar currentStep={2} totalSteps={3} label="verifikasi email" />

          <div className="space-y-1.5">
            <h1
              ref={stepHeadingRef}
              tabIndex={-1}
              className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23]"
            >
              Cek email kamu
            </h1>
            <p className="text-[13.5px] leading-relaxed text-[#5C5E6B]">
              Kami mengirim kode 6 digit ke{' '}
              <strong className="font-semibold text-[#191A23]">{normalizedEmail}</strong>. Tempel
              atau ketik kodenya di bawah.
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
              disabled={isOtpRateLimited || otpError.code === 'OTP_EXPIRED'}
              isMuted={isOtpRateLimited || otpError.code === 'OTP_EXPIRED'}
              hasError={otpError.code === 'OTP_INVALID' || otpError.code === 'OTP_MAX_ATTEMPTS'}
              describedBy={otpError.message ? 'reg-otp-error' : undefined}
            />

            <OtpErrorBanner id="reg-otp-error" code={otpError.code} message={otpError.message} />

            {/* Countdown & Resend row */}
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
                    onClick={() => requestOtp({ moveToStep2: false })}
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
                <span>{submitting ? 'Memverifikasi kode...' : 'Verifikasi email'}</span>
              </Button>
            )}
          </form>

          <p className="flex items-start gap-2 text-[12px] leading-relaxed text-[#5C5E6B]">
            <Mail className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#5C5E6B]" aria-hidden="true" />
            <span>
              Tidak ada di kotak masuk? Cek folder Spam atau Promosi. Pengirimnya{' '}
              <span className="font-mono text-[#191A23]">no-reply@vibesec.id</span>.
            </span>
          </p>
        </div>
      )}

      {/* STEP 3 — Buat Password (Figma 10) */}
      {step === 3 && (
        <div className="space-y-5">
          <StepProgressBar currentStep={3} totalSteps={3} label="buat password" />

          <div className="inline-flex items-center gap-1.5 rounded-full border-[1.5px] border-[#191A23] bg-[#B9FF66]/45 px-3 py-1 text-[12px] font-semibold text-[#191A23]">
            <Check className="h-3.5 w-3.5 stroke-[3]" aria-hidden="true" />
            <span>{normalizedEmail} terverifikasi</span>
          </div>

          <div className="space-y-1.5">
            <h1
              ref={stepHeadingRef}
              tabIndex={-1}
              className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23]"
            >
              Buat password
            </h1>
            <p className="text-[13.5px] leading-relaxed text-[#5C5E6B]">
              Password ini dipakai untuk masuk ke dashboard. Local agent tidak memakai password,
              cukup token sesi.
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
              id="reg-password"
              name="password"
              label="Password"
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                if (step3Error) setStep3Error('');
              }}
              placeholder="Vibe2026kampus"
              autoComplete="new-password"
              enterKeyHint="next"
            />

            <PasswordStrengthChecklist password={password} mode="register" />

            <PasswordInput
              id="reg-confirm-password"
              name="confirmPassword"
              label="Ulangi password"
              value={confirmPassword}
              onChange={(e) => {
                setConfirmPassword(e.target.value);
                if (step3Error) setStep3Error('');
              }}
              placeholder="••••••••••••••"
              autoComplete="new-password"
              enterKeyHint="done"
              hasError={Boolean(confirmPassword && password !== confirmPassword)}
            />

            <Button
              type="submit"
              variant="primary"
              disabled={submitting}
              className="mt-2 w-full justify-center"
            >
              <span>{submitting ? 'Mengaktifkan akun...' : 'Aktifkan akun'}</span>
            </Button>
          </form>
        </div>
      )}
    </AuthSplitLayout>
  );
}
