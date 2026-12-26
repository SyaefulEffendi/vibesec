import { createFinding } from '../owaspRules/findingFactory.js';
import { sliceSafeCodeSnippet } from './codeSlicer.js';

const CATEGORY = 'A09_LOGGING_ALERTING_FAILURES';

const JS_EXTS = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx']);
const SAFE_SENSITIVE_EXCEPTIONS =
  /\b(?:password_?hash|passwordHash|otp_?hash|otpHash|maskSecretValue|masked|hasPassword|passwordValid|validOld|isPassword)\b/i;

const JS_LOG_CALL_REGEX =
  /\b(?:console\.(?:log|info|debug|warn|error)|logger\.(?:log|info|debug|warn|error|trace))\s*\(([^;\n]{1,320})\)/;

const PHP_LOG_CALL_REGEX =
  /\b(?:error_log|var_dump|print_r|dd|Log::(?:info|debug|warning|error|notice))\s*\(([^;\n]{1,320})\)/;

const PY_LOG_CALL_REGEX =
  /\b(?:print|logging\.(?:info|debug|warning|error)|logger\.(?:info|debug|warning|error))\s*\(([^\n]{1,320})\)/;

// Identifier variabel/properti sensitif pada ekspresi kode (setelah string literal & komentar dibuang)
const SENSITIVE_ARG_REGEX =
  /\b(?:req\.headers\.(?:authorization|cookie)|headers\.(?:authorization|cookie)|req\.body\.password|password|passwd|userPassword|plainPassword|currentPassword|newPassword|confirmPassword|dbPassword|smtpPass|otpCode|rawOtp|jwtSecret|secretKey|apiKey|privateKey|accessToken|refreshToken|authToken|clientSecret|process\.env\.(?:JWT_SECRET|SMTP_PASS|GEMINI_API_KEY|API_KEY|DB_PASSWORD|SECRET_KEY))\b/i;

const PHP_SENSITIVE_ARG_REGEX =
  /(?:\$(?:password|passwd|plainPassword|newPassword|otp|otpCode|token|accessToken|apiKey|secret|secretKey|jwtSecret)\b|\$_(?:POST|GET|REQUEST)\s*\[\s*['"](?:password|passwd|token|otp|secret|api_key)['"]\s*\])/i;

const PY_SENSITIVE_ARG_REGEX =
  /\b(?:password|passwd|plain_password|new_password|otp_code|raw_otp|api_key|secret_key|jwt_secret|access_token|refresh_token|private_key)\b/i;

const AUTH_FILE_PATH_REGEX = /(?:auth|login|signin|session|server|controller|route)/i;
const LOGIN_HANDLER_REGEX =
  /(?:\.(?:post|all)\s*\(\s*['"`][^'"`]*\/(?:login|signin|masuk|authenticate)\b|export\s+(?:async\s+)?function\s+login\s*\(|(?:async\s+)?function\s+login\s*\(|def\s+login\s*\(|Route::post\s*\(\s*['"`][^'"`]*\/?(?:login|signin)\b)/i;
const AUTH_FAILURE_CODE_REGEX =
  /(?:\.status\s*\(\s*401\s*\)|status\s*:\s*401\b|http_response_code\s*\(\s*401\s*\)|abort\s*\(\s*401\s*\)|bcrypt\.compare\s*\(|password_verify\s*\(|check_password_hash\s*\()/i;
const AUTH_LOG_PRESENT_REGEX =
  /\b(?:console\.(?:warn|error|info|log)|logger\.(?:warn|error|info)|winston|pino|morgan|Log::(?:warning|error|info|notice)|error_log|logging\.(?:warning|error|info)|auditLog|logSecurityEvent)\b/;

function stripJsStringsAndRegex(line = '') {
  let out = '';
  let i = 0;
  const n = line.length;
  let prev = '';

  while (i < n) {
    const ch = line[i];
    if (ch === '/' && line[i + 1] === '/') break;

    if (ch === "'" || ch === '"' || ch === '`') {
      const q = ch;
      if (q === '`') {
        // Untuk template literal, pertahankan ekspresi ${...} agar `${password}` tetap terdeteksi!
        i += 1;
        out += ' ';
        while (i < n) {
          if (line[i] === '\\') {
            i += 2;
            continue;
          }
          if (line[i] === '$' && line[i + 1] === '{') {
            i += 2;
            out += ' ';
            let depth = 1;
            while (i < n && depth > 0) {
              if (line[i] === '{') depth += 1;
              else if (line[i] === '}') depth -= 1;
              if (depth > 0) out += line[i];
              i += 1;
            }
            out += ' ';
            continue;
          }
          if (line[i] === '`') {
            i += 1;
            break;
          }
          i += 1;
        }
        prev = '`';
        continue;
      }

      out += ' ';
      i += 1;
      while (i < n) {
        if (line[i] === '\\') {
          i += 2;
          continue;
        }
        if (line[i] === q) {
          i += 1;
          break;
        }
        i += 1;
      }
      prev = q;
      continue;
    }

    if (ch === '/' && line[i + 1] !== '*' && (prev === '' || '(=,:[!&|?{};\n'.includes(prev))) {
      let j = i + 1;
      let inClass = false;
      let closed = false;
      while (j < n) {
        if (line[j] === '\\') {
          j += 2;
          continue;
        }
        if (line[j] === '[') inClass = true;
        else if (line[j] === ']') inClass = false;
        else if (line[j] === '/' && !inClass) {
          closed = true;
          j += 1;
          while (j < n && /[a-z]/i.test(line[j])) j += 1;
          break;
        }
        j += 1;
      }
      if (closed) {
        out += ' ';
        i = j;
        prev = '/';
        continue;
      }
    }

    out += ch;
    if (!/\s/.test(ch)) prev = ch;
    i += 1;
  }
  return out;
}

function stripQuotedStringsSimple(line = '') {
  return String(line).replace(/(['"])(?:\\.|(?!\1).)*\1/g, ' ');
}

function dedupeByFile(items, limit = 3) {
  const seen = new Set();
  const out = [];
  for (const item of items) {
    if (seen.has(item.filePath)) continue;
    seen.add(item.filePath);
    out.push(item);
    if (out.length >= limit) break;
  }
  return out;
}

function isFrontendUiFile(relPath = '') {
  return /(?:^|\/)(?:components|pages|views|public)\/|\.(?:jsx|tsx|vue|html)$/i.test(relPath);
}

/**
 * Modul Local SAST OWASP A09:2025 — Security Logging and Alerting Failures:
 * 1. Deteksi pencetakan variabel password/token/OTP/secret/Authorization di console.log / logger / error_log / print
 * 2. Cek apakah handler login backend mencatat kegagalan autentikasi (401) pada log keamanan
 */
export function runSastLoggingAuditScanner(files, { onFinding } = {}) {
  const findings = [];
  const emit = (finding) => {
    findings.push(finding);
    onFinding?.(finding);
  };

  if (!Array.isArray(files) || files.length === 0) return findings;

  const sensitiveLogs = [];
  const missingAuthLogs = [];
  let scannedCount = 0;

  for (const file of files) {
    if (!file || file.isEnvFile || !file.content) continue;
    if (/\.(test|spec)\.[jt]sx?$/i.test(file.relPath)) continue;

    const ext = file.ext || '';
    const isJs = JS_EXTS.has(ext);
    const isPhp = ext === '.php' || /\.blade\.php$/i.test(file.relPath);
    const isPy = ext === '.py';
    if (!isJs && !isPhp && !isPy) continue;

    scannedCount += 1;
    const content = file.content;
    const lines = content.split(/\r?\n/);
    const isAuthContextFile = AUTH_FILE_PATH_REGEX.test(file.relPath);

    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx];
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('#')) {
        continue;
      }
      const lineNumber = idx + 1;

      if (isJs) {
        const codeOnly = stripJsStringsAndRegex(line);
        const m = JS_LOG_CALL_REGEX.exec(codeOnly);
        if (!m) continue;
        const argsExpr = m[1] || '';
        if (SAFE_SENSITIVE_EXCEPTIONS.test(argsExpr)) continue;

        const sensMatch = SENSITIVE_ARG_REGEX.exec(argsExpr);
        const bodyLogInAuth = isAuthContextFile && /\breq\.body\b/.test(argsExpr);
        if (sensMatch || bodyLogInAuth) {
          sensitiveLogs.push({
            filePath: file.relPath,
            lineNumber,
            symbol: sensMatch ? sensMatch[0] : 'req.body (auth handler)',
            snippet: sliceSafeCodeSnippet(content, lineNumber),
          });
        }
      } else if (isPhp) {
        const m = PHP_LOG_CALL_REGEX.exec(line);
        if (!m) continue;
        const argsExpr = m[1] || '';
        if (SAFE_SENSITIVE_EXCEPTIONS.test(argsExpr)) continue;
        const sensMatch = PHP_SENSITIVE_ARG_REGEX.exec(argsExpr);
        if (sensMatch) {
          sensitiveLogs.push({
            filePath: file.relPath,
            lineNumber,
            symbol: sensMatch[0],
            snippet: sliceSafeCodeSnippet(content, lineNumber),
          });
        }
      } else if (isPy) {
        const cleanPy = line.split('#')[0];
        const m = PY_LOG_CALL_REGEX.exec(cleanPy);
        if (!m) continue;
        const argsNoStrings = stripQuotedStringsSimple(m[1] || '');
        if (SAFE_SENSITIVE_EXCEPTIONS.test(argsNoStrings)) continue;
        const sensMatch = PY_SENSITIVE_ARG_REGEX.exec(argsNoStrings);
        if (sensMatch) {
          sensitiveLogs.push({
            filePath: file.relPath,
            lineNumber,
            symbol: sensMatch[0],
            snippet: sliceSafeCodeSnippet(content, lineNumber),
          });
        }
      }
    }

    // 2. Cek logging kegagalan autentikasi pada handler login sisi backend
    if (!isFrontendUiFile(file.relPath) && LOGIN_HANDLER_REGEX.test(content)) {
      const loginIdx = lines.findIndex((ln) => LOGIN_HANDLER_REGEX.test(ln));
      if (loginIdx >= 0) {
        const windowLines = lines.slice(loginIdx, Math.min(lines.length, loginIdx + 95));
        const windowText = windowLines.join('\n');
        const hasAuthFailureBranch = AUTH_FAILURE_CODE_REGEX.test(windowText);
        const hasFailureLogging = AUTH_LOG_PRESENT_REGEX.test(windowText);
        if (hasAuthFailureBranch && !hasFailureLogging) {
          const failRelIdx = windowLines.findIndex((ln) => AUTH_FAILURE_CODE_REGEX.test(ln));
          const targetLine = loginIdx + (failRelIdx >= 0 ? failRelIdx : 0) + 1;
          missingAuthLogs.push({
            filePath: file.relPath,
            lineNumber: targetLine,
            snippet: sliceSafeCodeSnippet(content, targetLine),
          });
        }
      }
    }
  }

  for (const item of dedupeByFile(sensitiveLogs, 3)) {
    emit(
      createFinding({
        rule_code: 'SAST_A09_SENSITIVE_LOG_EXPOSURE',
        owasp_category: CATEGORY,
        detection_source: 'SAST',
        status_badge: 'PERINGATAN',
        severity: 'MEDIUM',
        check_title: `[SAST] Kebocoran Data Sensitif di Log (${item.symbol}) di ${item.filePath}:${item.lineNumber}`,
        technical_detail: `Kode pada "${item.filePath}" baris ${item.lineNumber} mencetak variabel/objek sensitif (${item.symbol}) ke console/logger. Jika log disimpan atau diakses pihak lain, kredensial pengguna akan terekspos.`,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.filePath}:${item.lineNumber} -> log(${item.symbol})`,
      })
    );
  }

  for (const item of dedupeByFile(missingAuthLogs, 2)) {
    emit(
      createFinding({
        rule_code: 'SAST_A09_MISSING_AUTH_FAILURE_LOGGING',
        owasp_category: CATEGORY,
        detection_source: 'SAST',
        status_badge: 'INFO',
        severity: 'LOW',
        check_title: `[SAST] Gagal Login Belum Dicatat di Log Keamanan (${item.filePath}:${item.lineNumber})`,
        technical_detail: `Handler autentikasi pada "${item.filePath}" sekitar baris ${item.lineNumber} menolak kredensial salah (HTTP 401) tanpa mencatat peristiwa kegagalan login (audit trail). Status INFO (tidak memotong skor), namun penting untuk deteksi brute-force.`,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.filePath}:${item.lineNumber} -> 401 tanpa audit log`,
      })
    );
  }

  if (scannedCount > 0 && sensitiveLogs.length === 0 && missingAuthLogs.length === 0) {
    emit(
      createFinding({
        rule_code: 'SAST_A09_LOGGING_AUDIT',
        owasp_category: CATEGORY,
        detection_source: 'SAST',
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: '[SAST] Praktik Security Logging Aman (OWASP A09:2025)',
        technical_detail: `Pemindaian ${scannedCount} file kode lokal tidak menemukan pencetakan password/token/OTP ke console/logger maupun handler login tanpa pencatatan kegagalan autentikasi.`,
        target_origin: 'sast://logging-audit',
      })
    );
  }

  return findings;
}
