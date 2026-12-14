/**
 * Kalkulator Skor Keamanan & Grade VibeSec (FR-REP-01, Figma 05, 06, 16).
 *
 * Rumus deterministik:
 *   Skor = max(0, 100 - ΣW)
 *   W: CRITICAL = 25, HIGH = 15, MEDIUM = 7, LOW/INFO/LULUS = 0
 *   Deduplikasi penalti per pasangan unik (rule_code, target_origin)
 *   Rentang Grade: A (90-100), B (80-89), C (70-79), D (60-69), E (40-59), F (0-39)
 */

export const SEVERITY_WEIGHTS = {
  CRITICAL: 25,
  HIGH: 15,
  MEDIUM: 7,
  LOW: 0,
  NONE: 0,
};

export const GRADE_RANGES = {
  A: '90–100',
  B: '80–89',
  C: '70–79',
  D: '60–69',
  E: '40–59',
  F: '0–39',
};

export function scoreToGrade(score) {
  const s = Number(score || 0);
  if (s >= 90) return 'A';
  if (s >= 80) return 'B';
  if (s >= 70) return 'C';
  if (s >= 60) return 'D';
  if (s >= 40) return 'E';
  return 'F';
}

export function getPenaltyForFinding(finding) {
  if (!finding || finding.status_badge !== 'PERINGATAN') return 0;
  return SEVERITY_WEIGHTS[finding.severity] ?? 0;
}

export function calculateSecurityScore(findings = []) {
  const penalizedKeys = new Set();
  const penalizedItems = [];
  const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };

  let totalPenalty = 0;
  let warning = 0;
  let info = 0;
  let pass = 0;

  for (const f of findings) {
    if (!f) continue;
    if (f.status_badge === 'PERINGATAN') {
      warning += 1;
      const originKey = (f.target_origin || 'default').toLowerCase();
      const dedupeKey = `${f.rule_code}::${originKey}`;
      if (!penalizedKeys.has(dedupeKey)) {
        penalizedKeys.add(dedupeKey);
        const weight = SEVERITY_WEIGHTS[f.severity] ?? 0;
        if (weight > 0) {
          totalPenalty += weight;
          if (severityCounts[f.severity] !== undefined) {
            severityCounts[f.severity] += 1;
          }
          penalizedItems.push({
            ruleCode: f.rule_code,
            targetOrigin: f.target_origin || null,
            severity: f.severity,
            penalty: weight,
          });
        }
      }
    } else if (f.status_badge === 'INFO') {
      info += 1;
    } else if (f.status_badge === 'LULUS') {
      pass += 1;
    }
  }

  const score = Math.max(0, Math.min(100, 100 - totalPenalty));
  const grade = scoreToGrade(score);
  const gradeRange = GRADE_RANGES[grade] || '0–39';

  const penaltyParts = [];
  if (severityCounts.CRITICAL > 0) penaltyParts.push(`${severityCounts.CRITICAL} CRITICAL (−25)`);
  if (severityCounts.HIGH > 0) penaltyParts.push(`${severityCounts.HIGH} HIGH (−15)`);
  if (severityCounts.MEDIUM > 0) penaltyParts.push(`${severityCounts.MEDIUM} MEDIUM (−7)`);

  const weightsExpr = penalizedItems.map((p) => p.penalty).join(' + ');
  const formulaText =
    penalizedItems.length > 0
      ? `100 − (${weightsExpr}) = ${score}`
      : '100 − 0 = 100';

  const summaryText =
    warning === 0
      ? 'Tidak ada celah berisiko yang terdeteksi. Siap untuk tahap verifikasi lanjutan.'
      : `${warning} celah perlu diperbaiki sebelum deploy.${
          penaltyParts.length > 0 ? ` Penalti: ${penaltyParts.join(' + ')}.` : ''
        }`;

  return {
    score,
    grade,
    gradeRange,
    totalPenalty,
    penalizedItems,
    severityCounts,
    counts: { warning, info, pass },
    formulaText,
    summaryText,
  };
}
