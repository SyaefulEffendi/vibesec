import { Card } from './Card';

export function DailyQuotaCard({
  used = 0,
  limit = 5,
  role = 'USER',
  className = '',
}) {
  const isAdmin = role === 'ADMIN';
  const remaining = isAdmin ? Infinity : Math.max(0, limit - used);

  return (
    <Card variant="signal" shadow="card" className={`px-7 py-[22px] ${className}`}>
      <p className="text-[12px] font-medium text-[#191A23]">Kuota scan harian</p>

      {isAdmin ? (
        <>
          <div className="mt-2 flex items-end gap-2">
            <span className="text-[48px] font-bold leading-none tracking-[-0.04em]">
              Tanpa batas
            </span>
          </div>
          <p className="mt-2.5 text-[14px] font-medium text-[#191A23]">
            {used} scan dijalankan hari ini
          </p>
        </>
      ) : (
        <>
          <div className="mt-2 flex items-end gap-2">
            <span className="text-[64px] font-bold leading-[0.9] tracking-[-0.04em]">
              {remaining}
            </span>
            <span className="pb-1 text-[24px] font-semibold">/ {limit}</span>
          </div>
          <p className="mt-2.5 text-[14px] font-medium text-[#191A23]">
            scan tersisa hari ini
          </p>
          <div
            className="mt-3 flex gap-1.5"
            role="img"
            aria-label={`${remaining} dari ${limit} scan tersisa hari ini`}
          >
            {Array.from({ length: limit }).map((_, idx) => {
              const filled = idx < remaining;
              return (
                <span
                  key={idx}
                  className={`h-3.5 flex-1 rounded-[4px] border-2 border-[#191A23] ${
                    filled ? 'bg-[#191A23]' : 'bg-[#B9FF66]'
                  }`}
                />
              );
            })}
          </div>
        </>
      )}

      <p className="mt-3 font-mono text-[11px] text-[#191A23]">
        Reset otomatis 00:00 WIB, role: {role}
      </p>
    </Card>
  );
}
