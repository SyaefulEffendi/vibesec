/**
 * Pemetaan tag kategori resmi OWASP Top 10:2025 (A01–A10),
 * sekaligus tetap mendukung kode legacy 2021 agar tampilan riwayat lama selalu rapi.
 */
const OWASP_MAP = {
  A01: { code: 'A01', label: 'Broken Access' },
  A01_BROKEN_ACCESS_CONTROL: { code: 'A01', label: 'Broken Access' },

  A02: { code: 'A02', label: 'Misconfiguration' },
  A02_SECURITY_MISCONFIGURATION: { code: 'A02', label: 'Misconfiguration' },

  A03: { code: 'A03', label: 'Supply Chain' },
  A03_SOFTWARE_SUPPLY_CHAIN_FAILURES: { code: 'A03', label: 'Supply Chain' },

  A04: { code: 'A04', label: 'Crypto & Secrets' },
  A04_CRYPTOGRAPHIC_FAILURES: { code: 'A04', label: 'Crypto & Secrets' },

  A05: { code: 'A05', label: 'Injection' },
  A05_INJECTION: { code: 'A05', label: 'Injection' },

  A06: { code: 'A06', label: 'Insecure Design' },
  A06_INSECURE_DESIGN: { code: 'A06', label: 'Insecure Design' },

  A07: { code: 'A07', label: 'Authentication' },
  A07_AUTH_FAILURES: { code: 'A07', label: 'Authentication' },

  A08: { code: 'A08', label: 'Data Integrity' },
  A08_DATA_INTEGRITY_FAILURES: { code: 'A08', label: 'Data Integrity' },

  A09: { code: 'A09', label: 'Logging & Alerting' },
  A09_LOGGING_ALERTING_FAILURES: { code: 'A09', label: 'Logging & Alerting' },

  A10: { code: 'A10', label: 'Exception Handling' },
  A10_EXCEPTIONAL_CONDITIONS: { code: 'A10', label: 'Exception Handling' },

  // Kompatibilitas mundur enum 2021 -> tampilan 2025
  A02_CRYPTOGRAPHIC_FAILURES: { code: 'A04', label: 'Crypto & Secrets' },
  A03_INJECTION: { code: 'A05', label: 'Injection' },
  A05_SECURITY_MISCONFIGURATION: { code: 'A02', label: 'Misconfiguration' },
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
