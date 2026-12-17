import chalk from 'chalk';

/**
 * Bahasa visual CLI persis Figma Frame 15 — CLI vibesec-agent:
 * ✔ Lulus atau langkah berhasil
 * ▲ Peringatan, mengurangi skor
 * ● Info, tidak mengurangi skor
 * ⏸ Menunggu aksi kamu
 * ▶ Melanjutkan Fase 2
 * ⊘ Dilewati oleh action blacklist
 * ✕ Error fatal (originGuard, port mati, server crash)
 */
export function printBanner(version = '3.0.0') {
  console.log('');
  console.log(
    chalk.bgHex('#B9FF66').hex('#191A23').bold(' vibesec ') +
      ' ' +
      chalk.white(`agent v${version}`) +
      '  ' +
      chalk.gray('Hybrid DAST + Local SAST untuk OWASP Top 10')
  );
  console.log('');
}

export function logPhaseHeader(phaseLabel, subtitle) {
  console.log('');
  console.log(chalk.bold.white(phaseLabel) + ' ' + chalk.gray(subtitle));
}

export function logPass(message, rightHint = '') {
  const suffix = rightHint ? '  ' + chalk.gray(rightHint) : '';
  console.log(`  ${chalk.hex('#B9FF66')('✔')} ${chalk.white(message)}${suffix}`);
}

export function logPassRule(owaspCode, message) {
  console.log(
    `  ${chalk.hex('#B9FF66')('✔')} ${chalk.hex('#B9FF66').bold(owaspCode)} ${chalk.white(message)}`
  );
}

export function logWarn(owaspCode, message) {
  console.log(
    `  ${chalk.hex('#FE6B6B')('▲')} ${chalk.hex('#B9FF66').bold(owaspCode)} ${chalk.hex('#FE6B6B')(message)}`
  );
}

export function logInfo(owaspCode, message) {
  console.log(
    `  ${chalk.white('●')} ${chalk.hex('#9A9CA8').bold(owaspCode)} ${chalk.hex('#D9DAE0')(message)}`
  );
}

export function logPause(title, subtitle) {
  console.log('');
  console.log(`  ${chalk.bgHex('#191A23').white('⏸')} ${chalk.bold.white(title)}`);
  if (subtitle) {
    console.log(`    ${chalk.gray(subtitle)}`);
  }
}

export function logResume(message) {
  console.log(`  ${chalk.hex('#B9FF66')('▶')} ${chalk.hex('#B9FF66')(message)}`);
}

export function logBlacklist(message) {
  console.log(`  ${chalk.gray('⊘')} ${chalk.gray(message)}`);
}

export function logError(title, hint = '') {
  console.log('');
  console.log(`  ${chalk.hex('#FE6B6B').bold('✕')} ${chalk.hex('#FE6B6B')(title)}`);
  if (hint) {
    console.log(`    ${chalk.gray(hint)}`);
  }
}

export function renderProgressBar(percent, width = 34) {
  const clamped = Math.max(0, Math.min(100, Math.round(percent)));
  const filled = Math.round((clamped / 100) * width);
  const empty = Math.max(0, width - filled);
  return chalk.hex('#B9FF66')('█'.repeat(filled)) + chalk.hex('#2F313E')('░'.repeat(empty));
}

export function logSummary({ warning, info, pass, score, grade, reportUrl }) {
  console.log('');
  console.log(chalk.gray('  ───────────────────────────────────────────────────────'));
  console.log(
    `  ${chalk.bold.white('Selesai.')} ` +
      `${chalk.hex('#FE6B6B').bold(`Peringatan ${warning}`)}  ` +
      `${chalk.white(`Info ${info}`)}  ` +
      `${chalk.hex('#B9FF66').bold(`Lulus ${pass}`)}  ` +
      `${chalk.bold.white(`Skor ${score} (${grade})`)}`
  );
  if (reportUrl) {
    console.log(`  ${chalk.gray('Laporan:')} ${chalk.hex('#B9FF66')(reportUrl)}`);
  }
  console.log('');
}
