import { parse } from '@babel/parser';
import { createFinding } from '../owaspRules/findingFactory.js';
import { sliceSafeCodeSnippet } from './codeSlicer.js';

const JS_EXTS = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx']);
const SQL_VERB_REGEX = /\b(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b/i;

/**
 * Depth-First Search (DFS) AST walker sederhana untuk pohon sintaks Babel (FR-SAST-03).
 */
function walkAstDfs(node, visitor, visited = new Set()) {
  if (!node || typeof node !== 'object' || visited.has(node)) return;
  visited.add(node);

  if (typeof node.type === 'string') {
    visitor(node);
  }

  for (const key of Object.keys(node)) {
    if (key === 'loc' || key === 'start' || key === 'end' || key === 'tokens' || key === 'comments') {
      continue;
    }
    const child = node[key];
    if (Array.isArray(child)) {
      for (const item of child) {
        if (item && typeof item === 'object') walkAstDfs(item, visitor, visited);
      }
    } else if (child && typeof child === 'object' && typeof child.type === 'string') {
      walkAstDfs(child, visitor, visited);
    }
  }
}

function getCalleeName(callee) {
  if (!callee) return '';
  if (callee.type === 'Identifier') return callee.name || '';
  if (callee.type === 'MemberExpression') {
    const obj = getCalleeName(callee.object);
    const prop = callee.property?.name || callee.property?.value || '';
    return obj ? `${obj}.${prop}` : prop;
  }
  return '';
}

function isDynamicSqlExpression(argNode) {
  if (!argNode) return false;
  if (argNode.type === 'TemplateLiteral' && argNode.expressions.length > 0) {
    const rawParts = argNode.quasis.map((q) => q.value?.raw || '').join(' ');
    return SQL_VERB_REGEX.test(rawParts);
  }
  if (argNode.type === 'BinaryExpression' && argNode.operator === '+') {
    const parts = [];
    const collectStrings = (n) => {
      if (!n) return;
      if (n.type === 'StringLiteral') parts.push(n.value);
      else if (n.type === 'BinaryExpression') {
        collectStrings(n.left);
        collectStrings(n.right);
      }
    };
    collectStrings(argNode);
    return SQL_VERB_REGEX.test(parts.join(' '));
  }
  return false;
}

function scanJsFileWithAst(file, buckets) {
  let ast;
  try {
    ast = parse(file.content, {
      sourceType: 'unambiguous',
      errorRecovery: true,
      plugins: [
        'jsx',
        'typescript',
        'decorators-legacy',
        'classProperties',
        'dynamicImport',
        'optionalChaining',
        'nullishCoalescingOperator',
      ],
    });
  } catch {
    return;
  }

  const fileHasCredentialsTrue = /Access-Control-Allow-Credentials['"`]\s*,\s*['"`]true['"`]|credentials\s*:\s*true/i.test(
    file.content
  );

  walkAstDfs(ast, (node) => {
    const line = node.loc?.start?.line || 1;

    // 1. XSS Sink: React dangerouslySetInnerHTML
    if (node.type === 'JSXAttribute' && node.name?.name === 'dangerouslySetInnerHTML') {
      buckets.xss.push({
        filePath: file.relPath,
        lineNumber: line,
        sink: 'dangerouslySetInnerHTML',
        snippet: sliceSafeCodeSnippet(file.content, line),
      });
    }

    // 2. XSS Sink: el.innerHTML = ... / el.outerHTML = ...
    if (
      node.type === 'AssignmentExpression' &&
      node.left?.type === 'MemberExpression' &&
      ['innerHTML', 'outerHTML'].includes(node.left.property?.name) &&
      node.right?.type !== 'StringLiteral'
    ) {
      buckets.xss.push({
        filePath: file.relPath,
        lineNumber: line,
        sink: `.${node.left.property.name}`,
        snippet: sliceSafeCodeSnippet(file.content, line),
      });
    }

    if (node.type === 'CallExpression') {
      const calleeName = getCalleeName(node.callee);
      const firstArg = node.arguments?.[0];
      const secondArg = node.arguments?.[1];

      // 3. XSS Sink: document.write(...)
      if (/^document\.write(ln)?$/.test(calleeName)) {
        buckets.xss.push({
          filePath: file.relPath,
          lineNumber: line,
          sink: calleeName,
          snippet: sliceSafeCodeSnippet(file.content, line),
        });
      }

      // 4. Raw SQL Concatenation: db.query(`SELECT ... ${x}`), prisma.$queryRawUnsafe(...)
      if (
        /(^|\.)(query|execute|\$queryRawUnsafe|\$executeRawUnsafe|raw)$/.test(calleeName) &&
        isDynamicSqlExpression(firstArg)
      ) {
        buckets.sqli.push({
          filePath: file.relPath,
          lineNumber: line,
          sink: calleeName,
          snippet: sliceSafeCodeSnippet(file.content, line),
        });
      }

      // 5. Dangerous Code / Command Execution: eval(dynamic), child_process.exec(template)
      if (calleeName === 'eval' && firstArg && firstArg.type !== 'StringLiteral') {
        buckets.codeExec.push({
          filePath: file.relPath,
          lineNumber: line,
          sink: 'eval()',
          snippet: sliceSafeCodeSnippet(file.content, line),
        });
      }
      if (
        /(^|\.)(exec|execSync)$/.test(calleeName) &&
        firstArg &&
        (firstArg.type === 'TemplateLiteral' || firstArg.type === 'BinaryExpression')
      ) {
        buckets.codeExec.push({
          filePath: file.relPath,
          lineNumber: line,
          sink: `${calleeName}()`,
          snippet: sliceSafeCodeSnippet(file.content, line),
        });
      }

      // 6. CORS Misconfiguration: res.setHeader('Access-Control-Allow-Origin', origin || '*') atau cors({ origin: '*', credentials: true })
      if (/setHeader$/.test(calleeName) && firstArg?.type === 'StringLiteral') {
        const hdr = firstArg.value.toLowerCase();
        if (hdr === 'access-control-allow-origin' && fileHasCredentialsTrue && secondArg) {
          const lineCode = (file.content.split(/\r?\n/)[line - 1] || '').trim();
          const reflectsOrWildcard =
            secondArg.type === 'LogicalExpression' ||
            (secondArg.type === 'StringLiteral' && secondArg.value === '*') ||
            /origin/i.test(lineCode);
          // Abaikan jika berada di cabang whitelist ALLOWED_ORIGINS
          const contextWindow = file.content.split(/\r?\n/).slice(Math.max(0, line - 4), line + 1).join('\n');
          if (reflectsOrWildcard && !/ALLOWED_ORIGINS\.has|whitelist/i.test(contextWindow)) {
            buckets.cors.push({
              filePath: file.relPath,
              lineNumber: line,
              detail: `Header Access-Control-Allow-Origin diatur bebas bersama credentials: true.`,
              snippet: sliceSafeCodeSnippet(file.content, line),
            });
          }
        }

        // 7. Insecure Set-Cookie header tanpa HttpOnly/SameSite (kecuali hapus cookie Max-Age=0)
        if (hdr === 'set-cookie' && secondArg) {
          const lineCode = (file.content.split(/\r?\n/)[line - 1] || '').trim();
          const isDeleteCookie = /max-age\s*=\s*0/i.test(lineCode);
          const hasHttpOnly = /httponly/i.test(lineCode);
          const hasSameSite = /samesite\s*=/i.test(lineCode);
          if (!isDeleteCookie && (!hasHttpOnly || !hasSameSite)) {
            buckets.cookie.push({
              filePath: file.relPath,
              lineNumber: line,
              detail: `Header Set-Cookie di ${file.relPath}:${line} tidak menyertakan flag HttpOnly / SameSite.`,
              snippet: sliceSafeCodeSnippet(file.content, line),
            });
          }
        }
      }

      if (calleeName === 'cors' && firstArg?.type === 'ObjectExpression') {
        const props = firstArg.properties || [];
        const hasWildcardOrigin = props.some(
          (p) =>
            p.key?.name === 'origin' &&
            ((p.value?.type === 'StringLiteral' && p.value.value === '*') ||
              (p.value?.type === 'BooleanLiteral' && p.value.value === true))
        );
        const hasCreds = props.some(
          (p) =>
            p.key?.name === 'credentials' &&
            p.value?.type === 'BooleanLiteral' &&
            p.value.value === true
        );
        if (hasWildcardOrigin && hasCreds) {
          buckets.cors.push({
            filePath: file.relPath,
            lineNumber: line,
            detail: 'Middleware cors() mengaktifkan origin wildcard/true bersama credentials: true.',
            snippet: sliceSafeCodeSnippet(file.content, line),
          });
        }
      }
    }

    // 8. Insecure Cookie Object: { httpOnly: false }
    if (
      node.type === 'ObjectProperty' &&
      node.key?.name === 'httpOnly' &&
      node.value?.type === 'BooleanLiteral' &&
      node.value.value === false
    ) {
      buckets.cookie.push({
        filePath: file.relPath,
        lineNumber: line,
        detail: 'Konfigurasi cookie secara eksplisit menyetel httpOnly: false.',
        snippet: sliceSafeCodeSnippet(file.content, line),
      });
    }
  });
}

function scanNonJsFileWithRegex(file, buckets) {
  const lines = file.content.split(/\r?\n/);

  for (let idx = 0; idx < lines.length; idx += 1) {
    const lineNum = idx + 1;
    const line = lines[idx];

    if (file.isEnvFile) {
      if (/^\s*APP_DEBUG\s*=\s*true\b/i.test(line)) {
        buckets.debug.push({
          filePath: file.relPath,
          lineNumber: lineNum,
          detail: 'APP_DEBUG=true aktif pada file .env lokal.',
          snippet: sliceSafeCodeSnippet(file.content, lineNum, 2),
        });
      }
      continue;
    }

    // Vue v-html / Laravel Blade {!! ... !!}
    if (/\bv-html\s*=|\{!!\s*[^!]+!!\}/.test(line)) {
      buckets.xss.push({
        filePath: file.relPath,
        lineNumber: lineNum,
        sink: line.includes('v-html') ? 'v-html' : 'Blade {!! !!}',
        snippet: sliceSafeCodeSnippet(file.content, lineNum),
      });
    }

    // PHP / Laravel raw SQL concatenation
    if (
      file.ext === '.php' &&
      /(?:mysqli_query|mysql_query|DB::raw|DB::select)\s*\([^)]*(?:\.\s*\$|"\s*SELECT[^"]*\$)/i.test(line)
    ) {
      buckets.sqli.push({
        filePath: file.relPath,
        lineNumber: lineNum,
        sink: 'PHP Raw SQL',
        snippet: sliceSafeCodeSnippet(file.content, lineNum),
      });
    }

    // PHP dangerous exec / eval
    if (file.ext === '.php' && /\b(?:eval|shell_exec|system|passthru)\s*\(\s*\$/i.test(line)) {
      buckets.codeExec.push({
        filePath: file.relPath,
        lineNumber: lineNum,
        sink: 'PHP eval/exec',
        snippet: sliceSafeCodeSnippet(file.content, lineNum),
      });
    }
  }
}

/**
 * Local SAST AST & Pattern Scanner (FR-SAST-03):
 * Menganalisis JS/JSX/TS/TSX via Babel AST (DFS) serta PHP/Laravel/Vue/.env via pola terarah.
 */
export function runSastAstScanner(files = [], { onFinding } = {}) {
  const findings = [];
  const emit = (f) => {
    findings.push(f);
    onFinding?.(f);
  };

  const buckets = {
    xss: [],
    sqli: [],
    codeExec: [],
    cors: [],
    cookie: [],
    debug: [],
  };

  for (const file of files) {
    if (JS_EXTS.has(file.ext) && !file.isEnvFile) {
      scanJsFileWithAst(file, buckets);
    } else {
      scanNonJsFileWithRegex(file, buckets);
    }
  }

  // Deduplikasi per file agar setiap file menyumbang temuan paling jelas
  const dedupeByFile = (arr, max = 3) => {
    const seen = new Set();
    const out = [];
    for (const item of arr) {
      if (seen.has(item.filePath)) continue;
      seen.add(item.filePath);
      out.push(item);
      if (out.length >= max) break;
    }
    return out;
  };

  // 1. XSS Sinks (A03)
  const xssItems = dedupeByFile(buckets.xss, 3);
  if (xssItems.length > 0) {
    for (const item of xssItems) {
      emit(
        createFinding({
          rule_code: 'SAST_A03_XSS_DANGEROUS_SINK',
          owasp_category: 'A03_INJECTION',
          detection_source: 'SAST',
          status_badge: 'PERINGATAN',
          severity: 'HIGH',
          check_title: `[SAST] Sink HTML Berisiko XSS (${item.sink}) di ${item.filePath}:${item.lineNumber}`,
          technical_detail: `Analisis AST menemukan penggunaan "${item.sink}" tanpa sanitasi di "${item.filePath}" baris ${item.lineNumber}.`,
          target_origin: `sast://${item.filePath}`,
          file_path: item.filePath,
          line_number: item.lineNumber,
          code_snippet: item.snippet,
          evidence_payload: `${item.filePath}:${item.lineNumber} -> ${item.sink}`,
        })
      );
    }
  } else {
    emit(
      createFinding({
        rule_code: 'SAST_A03_XSS_DANGEROUS_SINK',
        owasp_category: 'A03_INJECTION',
        detection_source: 'SAST',
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: '[SAST] Tidak Ada Sink XSS Berbahaya di Kode Sumber',
        technical_detail: `Analisis AST/kode pada ${files.length} file tidak menemukan penggunaan dangerouslySetInnerHTML, innerHTML, v-html, maupun Blade {!! !!}.`,
        target_origin: 'sast://project',
      })
    );
  }

  // 2. Raw SQL Concatenation (A03)
  const sqliItems = dedupeByFile(buckets.sqli, 3);
  if (sqliItems.length > 0) {
    for (const item of sqliItems) {
      emit(
        createFinding({
          rule_code: 'SAST_A03_RAW_SQL_CONCAT',
          owasp_category: 'A03_INJECTION',
          detection_source: 'SAST',
          status_badge: 'PERINGATAN',
          severity: 'CRITICAL',
          check_title: `[SAST] Potensi Raw SQL Concatenation (${item.sink}) di ${item.filePath}:${item.lineNumber}`,
          technical_detail: `Analisis AST mendeteksi penggabungan variabel dinamis langsung ke dalam string kueri SQL pada "${item.filePath}" baris ${item.lineNumber}.`,
          target_origin: `sast://${item.filePath}`,
          file_path: item.filePath,
          line_number: item.lineNumber,
          code_snippet: item.snippet,
          evidence_payload: `${item.filePath}:${item.lineNumber} -> ${item.sink}`,
        })
      );
    }
  } else {
    emit(
      createFinding({
        rule_code: 'SAST_A03_RAW_SQL_CONCAT',
        owasp_category: 'A03_INJECTION',
        detection_source: 'SAST',
        status_badge: 'LULUS',
        severity: 'NONE',
        check_title: '[SAST] Tidak Ada Pola Raw SQL Concatenation di Kode Sumber',
        technical_detail: `Analisis AST pada ${files.length} file tidak menemukan penggabungan variabel dinamis langsung ke raw query SQL.`,
        target_origin: 'sast://project',
      })
    );
  }

  // 3. Code / Command Execution Sinks (A03)
  for (const item of dedupeByFile(buckets.codeExec, 2)) {
    emit(
      createFinding({
        rule_code: 'SAST_A03_CODE_EXEC_SINK',
        owasp_category: 'A03_INJECTION',
        detection_source: 'SAST',
        status_badge: 'PERINGATAN',
        severity: 'CRITICAL',
        check_title: `[SAST] Eksekusi Dinamis Berbahaya (${item.sink}) di ${item.filePath}:${item.lineNumber}`,
        technical_detail: `Analisis AST mendeteksi pemanggilan ${item.sink} dengan argumen dinamis pada "${item.filePath}" baris ${item.lineNumber}.`,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.filePath}:${item.lineNumber} -> ${item.sink}`,
      })
    );
  }

  // 4. CORS Misconfig in Code (A01)
  for (const item of dedupeByFile(buckets.cors, 2)) {
    emit(
      createFinding({
        rule_code: 'SAST_A01_CORS_WILDCARD',
        owasp_category: 'A01_BROKEN_ACCESS_CONTROL',
        detection_source: 'SAST',
        status_badge: 'PERINGATAN',
        severity: 'HIGH',
        check_title: `[SAST] Konfigurasi CORS Bebas + Credentials di ${item.filePath}:${item.lineNumber}`,
        technical_detail: item.detail,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.filePath}:${item.lineNumber}`,
      })
    );
  }

  // 5. Insecure Cookie Config in Code (A07)
  for (const item of dedupeByFile(buckets.cookie, 2)) {
    emit(
      createFinding({
        rule_code: 'SAST_A07_INSECURE_COOKIE_CODE',
        owasp_category: 'A07_AUTH_FAILURES',
        detection_source: 'SAST',
        status_badge: 'PERINGATAN',
        severity: 'HIGH',
        check_title: `[SAST] Pengaturan Cookie Tanpa HttpOnly/SameSite di ${item.filePath}:${item.lineNumber}`,
        technical_detail: item.detail,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.filePath}:${item.lineNumber}`,
      })
    );
  }

  // 6. Debug Mode Active in .env (A05)
  for (const item of dedupeByFile(buckets.debug, 1)) {
    emit(
      createFinding({
        rule_code: 'SAST_A05_DEBUG_MISCONFIG',
        owasp_category: 'A05_SECURITY_MISCONFIGURATION',
        detection_source: 'SAST',
        status_badge: 'PERINGATAN',
        severity: 'MEDIUM',
        check_title: `[SAST] Mode Debug Aktif (APP_DEBUG=true) di ${item.filePath}:${item.lineNumber}`,
        technical_detail: item.detail,
        target_origin: `sast://${item.filePath}`,
        file_path: item.filePath,
        line_number: item.lineNumber,
        code_snippet: item.snippet,
        evidence_payload: `${item.filePath}:${item.lineNumber} -> APP_DEBUG=true`,
      })
    );
  }

  return findings;
}
