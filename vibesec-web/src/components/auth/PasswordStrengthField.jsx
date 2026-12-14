import { useId, useState } from 'react';
import { Check, Eye, EyeOff, Lock, X } from 'lucide-react';

export function evaluatePasswordClient(password) {
  const pwd = String(password || '');
  const checks = {
    minLength: pwd.length >= 8,
    hasUpperLower: /[A-Z]/.test(pwd) && /[a-z]/.test(pwd),
    hasNumber: /[0-9]/.test(pwd),
    hasSymbol: /[^A-Za-z0-9]/.test(pwd),
  };

  let score = 0;
  if (checks.minLength) score += 1;
  if (checks.hasUpperLower) score += 1;
  if (checks.hasNumber) score += 1;
  if (checks.hasSymbol) score += 1;

  let label = 'lemah';
  let hint = 'minimal 8 karakter, huruf besar/kecil, dan angka';
  if (score === 4) {
    label = 'sangat kuat';
    hint = '4 dari 4 aturan terpenuhi';
  } else if (score === 3 && checks.minLength && checks.hasUpperLower && checks.hasNumber) {
    label = 'cukup kuat';
    hint = 'tambahkan simbol untuk sangat kuat';
  } else if (score >= 2) {
    label = 'sedang';
    hint = 'lengkapi aturan yang belum terpenuhi';
  }

  const valid = checks.minLength && checks.hasUpperLower && checks.hasNumber;
  return { checks, score, label, hint, valid };
}

export function PasswordInput({
  id,
  name = 'password',
  label,
  value,
  onChange,
  onBlur,
  placeholder = '••••••••••••',
  autoComplete = 'current-password',
  required = true,
  rightLabel,
  hasError = false,
  describedBy,
  enterKeyHint = 'done',
}) {
  const autoId = useId();
  const fieldId = id || autoId;
  const [visible, setVisible] = useState(false);

  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <label htmlFor={fieldId} className="text-[13px] font-semibold text-[#191A23]">
          {label}
        </label>
        {rightLabel}
      </div>

      <div className="relative flex items-center">
        <Lock
          className="pointer-events-none absolute left-3.5 h-4 w-4 text-[#5C5E6B]"
          aria-hidden="true"
        />
        <input
          id={fieldId}
          name={name}
          type={visible ? 'text' : 'password'}
          value={value}
          onChange={onChange}
          onBlur={onBlur}
          placeholder={placeholder}
          autoComplete={autoComplete}
          spellCheck={false}
          required={required}
          enterKeyHint={enterKeyHint}
          aria-invalid={hasError ? 'true' : undefined}
          aria-describedby={describedBy}
          className={`min-h-[48px] w-full rounded-[12px] border-2 bg-white py-3 pl-10 pr-12 text-[15px] text-[#191A23] placeholder:text-[#9A9CA8] transition-shadow focus:shadow-[3px_3px_0px_0px_#B9FF66] ${
            hasError ? 'border-[#FE6B6B]' : 'border-[#191A23]'
          }`}
        />
        <button
          type="button"
          onClick={() => setVisible((prev) => !prev)}
          aria-pressed={visible}
          aria-label={visible ? 'Sembunyikan password' : 'Tampilkan password'}
          className="absolute right-2.5 inline-flex h-9 w-9 items-center justify-center rounded-[8px] text-[#5C5E6B] hover:bg-[#F6F6F8] hover:text-[#191A23] cursor-pointer"
        >
          {visible ? (
            <EyeOff className="h-4 w-4" aria-hidden="true" />
          ) : (
            <Eye className="h-4 w-4" aria-hidden="true" />
          )}
        </button>
      </div>
    </div>
  );
}

export function PasswordStrengthChecklist({
  password,
  mode = 'register',
  sameAsOldError = false,
}) {
  const { checks, score, label, hint } = evaluatePasswordClient(password);
  const hasInput = password.length > 0;

  const rules =
    mode === 'reset'
      ? [
          { key: 'minLength', text: 'Minimal 8 karakter', ok: checks.minLength },
          { key: 'upperLower', text: 'Huruf besar dan kecil', ok: checks.hasUpperLower },
          { key: 'number', text: 'Ada angka', ok: checks.hasNumber },
          {
            key: 'different',
            text: 'Berbeda dari password lama',
            ok: hasInput && !sameAsOldError,
          },
        ]
      : [
          { key: 'minLength', text: 'Minimal 8 karakter', ok: checks.minLength },
          { key: 'upperLower', text: 'Huruf besar dan kecil', ok: checks.hasUpperLower },
          { key: 'number', text: 'Ada angka', ok: checks.hasNumber },
          { key: 'symbol', text: 'Ada simbol (opsional)', ok: checks.hasSymbol, optional: true },
        ];

  return (
    <div className="space-y-3">
      {/* 4-segment strength bar */}
      <div className="space-y-1.5">
        <div className="grid grid-cols-4 gap-1.5" aria-hidden="true">
          {[1, 2, 3, 4].map((seg) => {
            const active = hasInput && score >= seg;
            let barColor = 'bg-[#D9DAE0]';
            if (active) {
              barColor = score <= 1 ? 'bg-[#FE6B6B]' : 'bg-[#B9FF66]';
            }
            return <span key={seg} className={`h-1.5 rounded-full transition-colors ${barColor}`} />;
          })}
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px]">
          <span className="font-semibold text-[#191A23]">
            Kekuatan: {hasInput ? label : 'belum diisi'}
          </span>
          <span className="text-[#5C5E6B]">{hasInput ? hint : 'isi password untuk melihat kekuatan'}</span>
        </div>
      </div>

      {/* Checklist grid (exact 2-column Figma 10 & 22) */}
      <ul className="grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2" aria-label="Syarat password">
        {rules.map((r) => (
          <li key={r.key} className="flex items-center gap-2 text-[12px]">
            <span
              className={`flex h-4 w-4 shrink-0 items-center justify-center rounded-full ${
                r.ok
                  ? 'bg-[#B9FF66] text-[#191A23] ring-1 ring-[#191A23]'
                  : 'bg-[#D9DAE0] text-[#5C5E6B]'
              }`}
              aria-hidden="true"
            >
              {r.ok ? <Check className="h-2.5 w-2.5 stroke-[3]" /> : <X className="h-2.5 w-2.5 stroke-[3]" />}
            </span>
            <span className={r.ok ? 'font-medium text-[#191A23]' : 'text-[#5C5E6B]'}>{r.text}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
