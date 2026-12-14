import { useId, useRef, useState } from 'react';

/**
 * Input OTP 6 digit dengan tampilan 6 kotak persis Figma (09, 09b, 21),
 * tetapi memakai 1 elemen <input type="text" inputMode="numeric" autoComplete="one-time-code">
 * sesuai panduan Modern Web Guidance agar paste, backspace, autofill, dan screen reader berjalan mulus.
 */
export function OtpInputBoxes({
  value = '',
  onChange,
  disabled = false,
  hasError = false,
  isMuted = false,
  label = 'Kode verifikasi 6 digit',
  describedBy,
}) {
  const inputId = useId();
  const inputRef = useRef(null);
  const [focused, setFocused] = useState(false);

  const digits = String(value || '')
    .replace(/\D/g, '')
    .slice(0, 6);

  const activeIndex = Math.min(digits.length, 5);

  function handleChange(e) {
    const cleaned = e.target.value.replace(/\D/g, '').slice(0, 6);
    onChange?.(cleaned);
  }

  return (
    <div className="relative">
      <label htmlFor={inputId} className="visually-hidden">
        {label}
      </label>

      <input
        ref={inputRef}
        id={inputId}
        name="otpCode"
        type="text"
        inputMode="numeric"
        autoComplete="one-time-code"
        autoCorrect="off"
        autoCapitalize="none"
        spellCheck={false}
        enterKeyHint="done"
        maxLength={6}
        disabled={disabled}
        aria-invalid={hasError ? 'true' : undefined}
        aria-describedby={describedBy}
        value={digits}
        onChange={handleChange}
        onFocus={() => setFocused(true)}
        onBlur={() => setFocused(false)}
        className="absolute inset-0 z-10 h-full w-full cursor-text opacity-0 disabled:cursor-not-allowed"
      />

      <div
        className="grid grid-cols-6 gap-2 sm:gap-2.5"
        aria-hidden="true"
        onClick={() => !disabled && inputRef.current?.focus()}
      >
        {Array.from({ length: 6 }).map((_, idx) => {
          const char = digits[idx] || '';
          const isActive = !disabled && focused && idx === activeIndex;

          let boxStyle = 'border-[#191A23] bg-white text-[#191A23]';
          if (disabled || isMuted) {
            boxStyle = 'border-[#D9DAE0] bg-[#F6F6F8] text-[#9A9CA8]';
          } else if (isActive) {
            boxStyle = 'border-[#191A23] bg-[#B9FF66] text-[#191A23] shadow-[2px_2px_0px_0px_#191A23]';
          } else if (hasError) {
            boxStyle = 'border-[#191A23] bg-white text-[#191A23] ring-1 ring-[#FE6B6B]';
          }

          return (
            <div
              key={idx}
              className={`flex h-[56px] items-center justify-center rounded-[12px] border-2 font-mono text-[24px] font-bold transition-colors sm:h-[62px] sm:text-[26px] ${boxStyle}`}
            >
              {char ? (
                <span>{char}</span>
              ) : isActive ? (
                <span className="h-6 w-[2px] animate-pulse bg-[#191A23]" />
              ) : null}
            </div>
          );
        })}
      </div>
    </div>
  );
}
