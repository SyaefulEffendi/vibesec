const OWASP_MAP = {
  A01: { code: 'A01', label: 'Broken Access' },
  A01_BROKEN_ACCESS_CONTROL: { code: 'A01', label: 'Broken Access' },
  A02: { code: 'A02', label: 'Crypto & Secrets' },
  A02_CRYPTOGRAPHIC_FAILURES: { code: 'A02', label: 'Crypto & Secrets' },
  A03: { code: 'A03', label: 'Injection' },
  A03_INJECTION: { code: 'A03', label: 'Injection' },
  A05: { code: 'A05', label: 'Misconfig' },
  A05_SECURITY_MISCONFIGURATION: { code: 'A05', label: 'Misconfig' },
  A07: { code: 'A07', label: 'Auth' },
  A07_AUTH_FAILURES: { code: 'A07', label: 'Auth' },
};

export function OwaspTag({ category, compact = false, className = '' }) {
  const item = OWASP_MAP[category] || { code: String(category || 'OWASP'), label: 'Runtime' };

  return (
    <span
      className={`inline-flex items-center overflow-hidden rounded-[8px] border-[1.5px] border-[#191A23] bg-white shadow-[2px_2px_0px_0px_#191A23] ${className}`}
    >
      <span className="bg-[#191A23] px-2 py-1.5 font-mono text-[11px] font-bold leading-none text-[#B9FF66]">
        {item.code}
      </span>
      {!compact && (
        <span className="px-2.5 py-1.5 text-[12px] font-semibold leading-none text-[#191A23]">
          {item.label}
        </span>
      )}
    </span>
  );
}
