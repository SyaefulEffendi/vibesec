/**
 * Indikator progres 3 langkah persis Figma (08, 09, 10, 20, 21, 22):
 * - Langkah selesai: Ink Black (#191A23)
 * - Langkah aktif: Acid Lime (#B9FF66)
 * - Langkah belum selesai: abu lembut (#D9DAE0)
 */
export function StepProgressBar({ currentStep = 1, totalSteps = 3, label }) {
  return (
    <div className="space-y-2" role="group" aria-label={`Progres langkah ${currentStep} dari ${totalSteps}`}>
      <div className="flex items-center gap-1.5" aria-hidden="true">
        {Array.from({ length: totalSteps }).map((_, idx) => {
          const stepNum = idx + 1;
          let colorClass = 'bg-[#D9DAE0]';
          if (stepNum < currentStep) colorClass = 'bg-[#191A23]';
          else if (stepNum === currentStep) colorClass = 'bg-[#B9FF66]';

          return (
            <span
              key={stepNum}
              className={`h-[4px] w-[54px] rounded-full transition-colors ${colorClass}`}
            />
          );
        })}
      </div>
      {label && (
        <p className="text-[12px] font-medium text-[#5C5E6B]">
          Langkah {currentStep} dari {totalSteps}: {label}
        </p>
      )}
    </div>
  );
}
