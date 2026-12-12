#!/usr/bin/env node
import chalk from 'chalk';

function parseArgs(argv) {
  const result = {
    token: null,
    server: process.env.VIBESEC_SERVER_URL || 'http://localhost:4000',
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      result.help = true;
    } else if (arg === '--token' || arg === '-t') {
      result.token = argv[i + 1] || null;
      i += 1;
    } else if (arg.startsWith('--token=')) {
      result.token = arg.slice('--token='.length);
    } else if (arg === '--server' || arg === '-s') {
      result.server = argv[i + 1] || result.server;
      i += 1;
    } else if (arg.startsWith('--server=')) {
      result.server = arg.slice('--server='.length);
    }
  }

  return result;
}

function printBanner() {
  console.log('');
  console.log(chalk.bgHex('#191A23').hex('#B9FF66').bold('  VIBESEC LOCAL AGENT v2.1.0  ') + ' Pure DAST · OWASP Top 10');
  console.log(chalk.gray('  Target lokal saja (http://localhost / http://127.0.0.1)\n'));
}

function printHelp() {
  printBanner();
  console.log('Penggunaan:');
  console.log('  vibesec-agent --token <SESSION_TOKEN> [--server http://localhost:4000]\n');
  console.log('Contoh:');
  console.log('  npm run agent -- --token VS-7741-K9P\n');
  console.log('Catatan: Modul crawler Playwright dan 5 rule OWASP diaktifkan pada Tahap 4 & 5.');
}

const args = parseArgs(process.argv.slice(2));

if (args.help || !args.token) {
  printHelp();
  process.exit(args.help ? 0 : 1);
}

printBanner();
console.log(chalk.hex('#B9FF66')('✔') + ` Token sesi terbaca : ${chalk.bold(args.token)}`);
console.log(chalk.hex('#B9FF66')('✔') + ` Server VibeSec     : ${chalk.cyan(args.server)}`);
console.log(
  chalk.yellow('ℹ') +
    ' Kerangka CLI Tahap 1 aktif. Handshake WebSocket & Playwright DAST akan diaktifkan pada Tahap 4.'
);
