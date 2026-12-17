/**
 * Helper pembentuk objek temuan (ScanFinding) terstandarisasi untuk 5 modul OWASP Top 10.
 * Menjamin semua field sesuai schema Prisma (ScanFinding) dan aman dikirim via WebSocket.
 */
export function createFinding({
  rule_code,
  owasp_category,
  detection_source = 'DAST',
  status_badge,
  severity,
  check_title,
  technical_detail,
  target_origin = null,
  target_url = null,
  element_selector = null,
  evidence_payload = null,
  file_path = null,
  line_number = null,
  code_snippet = null,
}) {
  let resolvedOrigin = target_origin;
  if (!resolvedOrigin && target_url) {
    try {
      resolvedOrigin = new URL(target_url).origin;
    } catch {
      resolvedOrigin = null;
    }
  }

  return {
    rule_code: String(rule_code).slice(0, 50),
    owasp_category,
    detection_source,
    status_badge,
    severity,
    check_title: String(check_title || '').slice(0, 200),
    technical_detail: String(technical_detail || '').slice(0, 2000),
    target_origin: resolvedOrigin ? String(resolvedOrigin).slice(0, 120) : null,
    target_url: target_url ? String(target_url).slice(0, 255) : null,
    element_selector: element_selector ? String(element_selector).slice(0, 300) : null,
    evidence_payload: evidence_payload ? String(evidence_payload).slice(0, 2000) : null,
    file_path: file_path ? String(file_path).replace(/\\/g, '/').slice(0, 500) : null,
    line_number: Number.isInteger(Number(line_number)) && Number(line_number) > 0 ? Number(line_number) : null,
    code_snippet: code_snippet ? String(code_snippet).slice(0, 3000) : null,
  };
}

export function extractOwaspShortCode(owaspCategory) {
  const map = {
    A01_BROKEN_ACCESS_CONTROL: 'A01',
    A02_CRYPTOGRAPHIC_FAILURES: 'A02',
    A03_INJECTION: 'A03',
    A05_SECURITY_MISCONFIGURATION: 'A05',
    A07_AUTH_FAILURES: 'A07',
  };
  return map[owaspCategory] || 'OWASP';
}
