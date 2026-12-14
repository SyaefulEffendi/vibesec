import { AlertTriangle, Ban, Clock, X } from 'lucide-react';

/**
 * Empat state error OTP persis Figma Frame 09b — OTP error states:
 * - OTP_INVALID (Kode salah + sisa percobaan)
 * - OTP_EXPIRED (Kode sudah lewat 5 menit)
 * - OTP_MAX_ATTEMPTS (Kode dibatalkan setelah 5 kali salah)
 * - OTP_RATE_LIMITED / OTP_COOLDOWN (Batas 3 kode / 15 menit tercapai)
 */
export function OtpErrorBanner({ code, message, id }) {
  if (!code && !message) return null;

  let title = 'Verifikasi gagal';
  let Icon = X;
  let iconClass = 'text-[#FE6B6B]';
  let boxClass = 'border-[#191A23] bg-[#F6F6F8]';

  if (code === 'OTP_INVALID') {
    title = 'Kode tidak cocok';
    Icon = X;
    iconClass = 'text-[#FE6B6B]';
  } else if (code === 'OTP_EXPIRED') {
    title = 'Kode sudah lewat 5 menit';
    Icon = Clock;
    iconClass = 'text-[#5C5E6B]';
    boxClass = 'border-[#D9DAE0] bg-[#F6F6F8]';
  } else if (code === 'OTP_MAX_ATTEMPTS') {
    title = 'Kode ini dibatalkan';
    Icon = Ban;
    iconClass = 'text-[#FE6B6B]';
  } else if (code === 'OTP_RATE_LIMITED' || code === 'OTP_COOLDOWN' || code === 'OTP_IP_RATE_LIMITED') {
    title = 'Terlalu banyak permintaan kode';
    Icon = AlertTriangle;
    iconClass = 'text-[#191A23]';
  }

  return (
    <div
      id={id}
      role="alert"
      className={`flex items-start gap-2.5 rounded-[12px] border-[1.5px] px-3.5 py-3 text-[12.5px] leading-relaxed text-[#191A23] ${boxClass}`}
    >
      <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${iconClass}`} aria-hidden="true" />
      <div className="space-y-0.5">
        <p className="font-bold text-[#191A23]">{title}</p>
        <p className="text-[#5C5E6B]">{message}</p>
      </div>
    </div>
  );
}
