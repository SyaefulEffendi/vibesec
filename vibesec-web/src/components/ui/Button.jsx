export function Button({
  variant = 'primary',
  size = 'md',
  type = 'button',
  className = '',
  children,
  ...props
}) {
  const base =
    'inline-flex items-center justify-center gap-2.5 font-semibold leading-none rounded-[12px] cursor-pointer select-none transition-transform duration-150 disabled:opacity-50 disabled:cursor-not-allowed active:translate-x-[2px] active:translate-y-[2px]';

  const sizes = {
    sm: 'px-4 py-2.5 text-[13px] min-h-[38px]',
    md: 'px-[22px] py-[14px] text-[15px] min-h-[46px]',
    lg: 'px-7 py-4 text-[16px] min-h-[52px]',
  };

  const variants = {
    primary:
      'bg-[#191A23] text-white shadow-[4px_4px_0px_0px_#B9FF66] hover:-translate-x-[1px] hover:-translate-y-[1px] hover:shadow-[5px_5px_0px_0px_#B9FF66]',
    secondary:
      'bg-[#B9FF66] text-[#191A23] border-2 border-[#191A23] shadow-[4px_4px_0px_0px_#191A23] hover:-translate-x-[1px] hover:-translate-y-[1px] hover:shadow-[5px_5px_0px_0px_#191A23]',
    ghost:
      'bg-white text-[#191A23] border-2 border-[#191A23] hover:bg-[#F6F6F8]',
    danger:
      'bg-[#FE6B6B] text-[#191A23] border-2 border-[#191A23] shadow-[4px_4px_0px_0px_#191A23] hover:-translate-x-[1px] hover:-translate-y-[1px]',
  };

  return (
    <button
      type={type}
      className={`${base} ${sizes[size] || sizes.md} ${variants[variant] || variants.primary} ${className}`}
      {...props}
    >
      {children}
    </button>
  );
}
