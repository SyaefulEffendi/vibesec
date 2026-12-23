import 'dotenv/config';
import bcrypt from 'bcryptjs';
import { PrismaClient } from '@prisma/client';
import { OWASP_FALLBACK_DICTIONARY } from '../src/utils/owaspFallbackDictionary.js';

const prisma = new PrismaClient();

const INITIAL_GROUND_TRUTHS = [
  {
    rule_code: 'OWASP_A01_AUTH_BYPASS',
    owasp_category: 'A01_BROKEN_ACCESS_CONTROL',
    scenario_title: 'Halaman /admin & API /api/admin/users dapat diakses tanpa login',
    target_endpoint: 'http://localhost:5000/api/admin/users',
    expected_warning: true,
    notes: 'Skenario celah A01 ditanam pada vulnerable-test-app',
  },
  {
    rule_code: 'OWASP_A01_CORS_MISCONFIG',
    owasp_category: 'A01_BROKEN_ACCESS_CONTROL',
    scenario_title: 'CORS memantulkan origin sembarang dengan credentials: true',
    target_endpoint: 'http://localhost:5000/api/profile',
    expected_warning: true,
    notes: 'Skenario celah CORS A01 pada backend dummy',
  },
  {
    rule_code: 'OWASP_A02_CLIENT_SECRET_LEAK',
    owasp_category: 'A04_CRYPTOGRAPHIC_FAILURES',
    scenario_title: 'API Key sensitif tertanam di bundel JS & localStorage frontend',
    target_endpoint: 'http://localhost:3000',
    expected_warning: true,
    notes: 'Skenario kebocoran API key client-side (OWASP A04:2025 Cryptographic Failures)',
  },
  {
    rule_code: 'OWASP_A02_SECRET_IN_URL',
    owasp_category: 'A04_CRYPTOGRAPHIC_FAILURES',
    scenario_title: 'Token sensitif dikirim melalui query string URL (?token=...)',
    target_endpoint: 'http://localhost:3000/reset-demo?token=vibesec_demo_secret_token_9981',
    expected_warning: true,
    notes: 'Skenario kebocoran secret di URL (OWASP A04:2025 Cryptographic Failures)',
  },
  {
    rule_code: 'OWASP_A03_XSS_REFLECTED_DOM',
    owasp_category: 'A05_INJECTION',
    scenario_title: 'Reflected/DOM XSS pada form komentar & pencarian',
    target_endpoint: 'http://localhost:3000/search',
    expected_warning: true,
    notes: 'Skenario XSS merender HTML tanpa escape (OWASP A05:2025 Injection)',
  },
  {
    rule_code: 'OWASP_A03_SQLI_ERROR_BASED',
    owasp_category: 'A05_INJECTION',
    scenario_title: 'Error-Based SQL Injection pada endpoint pencarian produk',
    target_endpoint: 'http://localhost:5000/api/products/search',
    expected_warning: true,
    notes: 'Skenario kebocoran SQL syntax error (OWASP A05:2025 Injection)',
  },
  {
    rule_code: 'OWASP_A05_SECURITY_HEADERS',
    owasp_category: 'A02_SECURITY_MISCONFIGURATION',
    scenario_title: 'Absennya header CSP, X-Frame-Options, dan X-Content-Type-Options',
    target_endpoint: 'http://localhost:5000',
    expected_warning: true,
    notes: 'Skenario missing security headers (OWASP A02:2025 Security Misconfiguration)',
  },
  {
    rule_code: 'OWASP_A05_SENSITIVE_FILE_EXPOSED',
    owasp_category: 'A02_SECURITY_MISCONFIGURATION',
    scenario_title: 'File /.env dan /.git/config dapat diunduh langsung (200 OK)',
    target_endpoint: 'http://localhost:5000/.env',
    expected_warning: true,
    notes: 'Skenario active file probing (OWASP A02:2025 Security Misconfiguration)',
  },
  {
    rule_code: 'OWASP_A07_COOKIE_FLAGS',
    owasp_category: 'A07_AUTH_FAILURES',
    scenario_title: 'Cookie sesi login tanpa atribut HttpOnly dan SameSite',
    target_endpoint: 'http://localhost:5000/api/auth/login',
    expected_warning: true,
    notes: 'Skenario cookie tidak aman A07',
  },
  {
    rule_code: 'OWASP_A07_LOGIN_RATE_LIMIT',
    owasp_category: 'A07_AUTH_FAILURES',
    scenario_title: 'Endpoint login tidak memiliki rate limiting (rentan brute-force)',
    target_endpoint: 'http://localhost:5000/api/auth/login',
    expected_warning: true,
    notes: 'Skenario tanpa rate limiter login A07',
  },
];

async function main() {
  console.log('[VibeSec Seed] Memulai seeding database...');

  const adminEmail = (process.env.ADMIN_EMAIL || 'admin@vibesec.id').toLowerCase().trim();
  const adminPassword = process.env.ADMIN_PASSWORD || 'AdminVibeSec2026!';
  const adminFullName = process.env.ADMIN_FULL_NAME || 'Admin Peneliti VibeSec';
  const passwordHash = await bcrypt.hash(adminPassword, 12);

  await prisma.user.upsert({
    where: { email: adminEmail },
    update: {
      full_name: adminFullName,
      role: 'ADMIN',
      is_verified: true,
    },
    create: {
      full_name: adminFullName,
      email: adminEmail,
      password_hash: passwordHash,
      role: 'ADMIN',
      is_verified: true,
      daily_scan_count: 0,
    },
  });
  console.log(`[VibeSec Seed] Akun ADMIN siap: ${adminEmail}`);

  for (const [cacheKey, tpl] of Object.entries(OWASP_FALLBACK_DICTIONARY)) {
    await prisma.remediationCache.upsert({
      where: { cache_key: cacheKey },
      update: {},
      create: {
        cache_key: cacheKey,
        plain_explanation: tpl.plain_explanation,
        recommendation: tpl.recommendation,
        ai_fix_prompt: tpl.ai_fix_prompt,
        model_used: 'fallback-seed',
      },
    });
  }
  console.log(
    `[VibeSec Seed] ${Object.keys(OWASP_FALLBACK_DICTIONARY).length} template fallback OWASP siap di remediation_caches.`
  );

  for (const item of INITIAL_GROUND_TRUTHS) {
    await prisma.accuracyGroundTruth.upsert({
      where: { rule_code: item.rule_code },
      update: {
        owasp_category: item.owasp_category,
        scenario_title: item.scenario_title,
        target_endpoint: item.target_endpoint,
        expected_warning: item.expected_warning,
        notes: item.notes,
      },
      create: item,
    });
  }
  console.log(
    `[VibeSec Seed] ${INITIAL_GROUND_TRUTHS.length} skenario ground truth vulnerable-test-app siap.`
  );
}

main()
  .catch((err) => {
    console.error('[VibeSec Seed] Gagal:', err);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
