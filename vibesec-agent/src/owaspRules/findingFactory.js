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
    A02_SECURITY_MISCONFIGURATION: 'A02',
    A03_SOFTWARE_SUPPLY_CHAIN_FAILURES: 'A03',
    A04_CRYPTOGRAPHIC_FAILURES: 'A04',
    A05_INJECTION: 'A05',
    A06_INSECURE_DESIGN: 'A06',
    A07_AUTH_FAILURES: 'A07',
    A08_DATA_INTEGRITY_FAILURES: 'A08',
    A09_LOGGING_ALERTING_FAILURES: 'A09',
    A10_EXCEPTIONAL_CONDITIONS: 'A10',
    // Kompatibilitas enum lama 2021
    A02_CRYPTOGRAPHIC_FAILURES: 'A04',
    A03_INJECTION: 'A05',
    A05_SECURITY_MISCONFIGURATION: 'A02',
  };
  return map[owaspCategory] || 'OWASP';
}
