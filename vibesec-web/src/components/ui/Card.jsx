export function Card({
  variant = 'surface',
  shadow = 'card',
  className = '',
  children,
  ...props
}) {
  const variants = {
    surface: 'bg-white text-[#191A23] border-2 border-[#191A23]',
    dark: 'surface-dark bg-[#191A23] text-white border-2 border-[#191A23]',
    signal: 'bg-[#B9FF66] text-[#191A23] border-2 border-[#191A23]',
    canvas: 'bg-[#F6F6F8] text-[#191A23] border-2 border-[#191A23]',
  };

  const shadows = {
    none: '',
    sm: 'shadow-[2px_2px_0px_0px_#191A23]',
    md: 'shadow-[4px_4px_0px_0px_#191A23]',
    card: 'shadow-[6px_6px_0px_0px_#191A23]',
    lg: 'shadow-[8px_8px_0px_0px_#191A23]',
  };

  return (
    <div
      className={`rounded-[20px] ${variants[variant] || variants.surface} ${shadows[shadow] ?? shadows.card} ${className}`}
      {...props}
    >
      {children}
    </div>
  );
}
