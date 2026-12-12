const BADGE_STYLES = {
  PERINGATAN: {
    container: 'bg-[#191A23] text-white border-[#191A23]',
    dot: 'bg-[#FE6B6B]',
    label: 'PERINGATAN',
  },
  INFO: {
    container: 'bg-white text-[#191A23] border-[#191A23]',
    dot: 'bg-[#9A9CA8]',
    label: 'INFO',
  },
  LULUS: {
    container: 'bg-[#B9FF66] text-[#191A23] border-[#191A23]',
    dot: 'bg-[#191A23]',
    label: 'LULUS',
  },
};

export function StatusBadge({ status = 'INFO', count, className = '' }) {
  const style = BADGE_STYLES[status] || BADGE_STYLES.INFO;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-[6px] border-[1.5px] px-2.5 py-[5px] font-mono text-[11px] font-bold tracking-[0.04em] leading-none ${style.container} ${className}`}
    >
      <span className={`h-1.5 w-1.5 rounded-[3px] ${style.dot}`} aria-hidden="true" />
      <span>{style.label}</span>
      {typeof count === 'number' && <span className="ml-0.5 opacity-90">({count})</span>}
    </span>
  );
}
