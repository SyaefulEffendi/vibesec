const GRADES = [
  { letter: 'A', range: '90–100' },
  { letter: 'B', range: '80–89' },
  { letter: 'C', range: '70–79' },
  { letter: 'D', range: '60–69' },
  { letter: 'E', range: '40–59' },
  { letter: 'F', range: '0–39' },
];

export function scoreToGrade(score) {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  if (score >= 40) return 'E';
  return 'F';
}

export function ScoreGauge({ score = 0, grade, showLegend = true, size = 150 }) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const activeGrade = grade || scoreToGrade(clamped);
  const fillColor = clamped < 40 ? '#FE6B6B' : '#B9FF66';

  return (
    <div className="flex flex-wrap items-center gap-8">
      <div className="vibesec-progress-ring-wrapper">
        <progress
          value={clamped}
          max={100}
          aria-label="Skor keamanan aplikasi"
          aria-valuetext={`${clamped} dari 100, Grade ${activeGrade}`}
          className="vibesec-progress-ring"
          style={{
            '--value': clamped,
            '--size': `${size}px`,
            '--fill-color': fillColor,
          }}
        />
        <div
          className="pointer-events-none absolute flex flex-col items-center justify-center leading-none"
          aria-hidden="true"
        >
          <span className="text-[44px] font-bold tracking-[-0.03em] text-white">
            {clamped}
          </span>
          <span className="mt-1 font-mono text-[11px] text-[#9A9CA8]">/ 100</span>
        </div>
      </div>

      {showLegend && (
        <ul className="flex flex-col gap-1.5" aria-label="Rentang grade keamanan">
          {GRADES.map((g) => {
            const isActive = g.letter === activeGrade;
            return (
              <li key={g.letter} className="flex items-center gap-2.5">
                <span
                  className={`flex h-6 w-6 items-center justify-center rounded-[6px] text-[12px] font-bold ${
                    isActive
                      ? 'bg-[#B9FF66] text-[#191A23]'
                      : 'bg-[#2A2B36] text-white'
                  }`}
                >
                  {g.letter}
                </span>
                <span
                  className={`font-mono text-[12px] ${
                    isActive ? 'font-bold text-[#B9FF66]' : 'text-[#9A9CA8]'
                  }`}
                >
                  {g.range}
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
