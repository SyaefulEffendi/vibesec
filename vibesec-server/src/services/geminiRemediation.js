import { getGeminiClient, getGeminiModelChain, isGeminiConfigured } from '../config/gemini.js';
import { prisma } from '../config/prisma.js';
import { getFallbackRemediation } from '../utils/owaspFallbackDictionary.js';

const BATCH_RESPONSE_JSON_SCHEMA = {
  type: 'object',
  properties: {
    items: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          finding_index: { type: 'integer' },
          plain_explanation: { type: 'string' },
          recommendation: { type: 'string' },
          ai_fix_prompt: { type: ['string', 'null'] },
        },
        required: ['finding_index', 'plain_explanation', 'recommendation'],
      },
    },
  },
  required: ['items'],
};

const SYSTEM_INSTRUCTION = [
  'Anda adalah konsultan keamanan web (AppSec) berbahasa Indonesia yang ramah pemula untuk mahasiswa dan developer vibe-coding.',
  'Tugas Anda: menerjemahkan hasil audit Hybrid DAST & Local SAST (OWASP Top 10:2025) ke dalam penjelasan bahasa awam yang jernih, rekomendasi perbaikan bernomor (1. 2. 3.), serta AI Fix Prompt siap tempel untuk Cursor/Copilot/Antigravity.',
  'Aturan wajib:',
  '1. Seluruh output HARUS berbahasa Indonesia baku yang mudah dipahami.',
  '2. Untuk status_badge "LULUS", jelaskan secara singkat mengapa aplikasi aman pada aspek tersebut dan set ai_fix_prompt menjadi null.',
  '3. Untuk status_badge "PERINGATAN" atau "INFO", berikan ai_fix_prompt yang spesifik: jika detection_source adalah "SAST" dan tersedia file_path serta line_number, WAJIB sebutkan nama file (file_path) dan nomor baris (line_number) yang bermasalah secara eksplisit; jika DAST, sebutkan endpoint/URL/selector bukti teknisnya. Pastikan instruksi tidak merusak logika bisnis lain dan akhiri dengan meminta AI editor menunjukkan diff-nya.',
  '4. JANGAN pernah mengarang nilai rahasia (API key/password) yang sudah disensor.',
  '5. Kembalikan JSON valid sesuai schema dengan tepat satu entri per finding_index yang dikirim.',
].join('\n');

function isFileSpecificSastFinding(finding) {
  if (!finding || finding.status_badge === 'LULUS') return false;
  const isSast =
    finding.detection_source === 'SAST' || String(finding.rule_code || '').startsWith('SAST_');
  return isSast && Boolean(finding.file_path);
}

function personalizeSastPrompt(finding, rawPrompt) {
  if (!rawPrompt || finding.status_badge === 'LULUS') return null;
  if (finding.detection_source !== 'SAST' || !finding.file_path) return rawPrompt;
  if (rawPrompt.includes(finding.file_path)) return rawPrompt;

  const loc = finding.line_number
    ? `${finding.file_path} (baris ${finding.line_number})`
    : finding.file_path;
  return `Target file: ${loc}\n\n${rawPrompt}`;
}

/**
 * Memanggil Google Gemini dalam SATU Single-Batch Request (PRD Aturan #5)
 * menggunakan rantai fallback model free-tier dari GEMINI_MODELS.
 */
async function callGeminiSingleBatch(batchInputs, projectContext = {}) {
  const ai = getGeminiClient();
  if (!ai || batchInputs.length === 0) {
    return { ok: false, reason: 'GEMINI_NOT_CONFIGURED', items: new Map(), modelUsed: null };
  }

  const models = getGeminiModelChain();
  const promptPayload = {
    project: {
      name: projectContext.projectName || 'Aplikasi Web Lokal',
      targetUrl: projectContext.targetUrl || 'http://localhost',
      backendPort: projectContext.backendPort || null,
      detectedStack: projectContext.detectedStack || null,
      scanMode: projectContext.scanMode || 'DAST_ONLY',
    },
    findings: batchInputs.map((b) => ({
      finding_index: b.index,
      rule_code: b.finding.rule_code,
      owasp_category: b.finding.owasp_category,
      detection_source: b.finding.detection_source || 'DAST',
      status_badge: b.finding.status_badge,
      severity: b.finding.severity,
      check_title: b.finding.check_title,
      technical_detail: b.finding.technical_detail,
      target_url: b.finding.target_url,
      element_selector: b.finding.element_selector,
      evidence_payload: b.finding.evidence_payload,
      file_path: b.finding.file_path || null,
      line_number: b.finding.line_number || null,
      code_snippet: b.finding.code_snippet || null,
    })),
  };

  const perModelTimeoutMs = Math.max(5000, Number(process.env.GEMINI_TIMEOUT_MS || 18_000));
  const totalBudgetMs = Math.max(perModelTimeoutMs, Number(process.env.GEMINI_TOTAL_BUDGET_MS || 32_000));
  const chainStartedAt = Date.now();
  let lastError = 'Unknown Gemini error';

  for (const model of models) {
    const remainingBudget = totalBudgetMs - (Date.now() - chainStartedAt);
    if (remainingBudget < 3000) {
      lastError = `${lastError} (batas waktu total Gemini tercapai)`;
      break;
    }

    const timeoutMs = Math.min(perModelTimeoutMs, remainingBudget);
    const controller = new AbortController();
    let timer = null;

    try {
      const startedAt = Date.now();
      const response = await Promise.race([
        ai.models.generateContent({
          model,
          contents: `Susun penjelasan bahasa awam, rekomendasi perbaikan, dan ai_fix_prompt untuk daftar temuan Hybrid DAST/SAST berikut:\n${JSON.stringify(
            promptPayload
          )}`,
          config: {
            systemInstruction: SYSTEM_INSTRUCTION,
            responseMimeType: 'application/json',
            responseJsonSchema: BATCH_RESPONSE_JSON_SCHEMA,
            temperature: 0.25,
            abortSignal: controller.signal,
          },
        }),
        new Promise((_, reject) => {
          timer = setTimeout(() => {
            controller.abort();
            reject(new Error(`Timeout setelah ${Math.round(timeoutMs / 1000)} detik`));
          }, timeoutMs);
        }),
      ]);

      clearTimeout(timer);

      const rawText = (response?.text || '').trim();
      if (!rawText) {
        lastError = `Model ${model} mengembalikan respons kosong.`;
        continue;
      }

      const parsed = JSON.parse(rawText);
      const itemsArray = Array.isArray(parsed?.items) ? parsed.items : [];
      const resultMap = new Map();

      for (const item of itemsArray) {
        if (typeof item?.finding_index === 'number' && item.plain_explanation && item.recommendation) {
          resultMap.set(item.finding_index, {
            plain_explanation: String(item.plain_explanation).trim().slice(0, 3000),
            recommendation: String(item.recommendation).trim().slice(0, 3000),
            ai_fix_prompt:
              item.ai_fix_prompt && String(item.ai_fix_prompt).trim()
                ? String(item.ai_fix_prompt).trim().slice(0, 4000)
                : null,
          });
        }
      }

      if (resultMap.size === 0) {
        lastError = `Model ${model} tidak mengembalikan item JSON yang sesuai schema.`;
        continue;
      }

      return {
        ok: true,
        modelUsed: model,
        latencyMs: Date.now() - startedAt,
        items: resultMap,
        reason: null,
      };
    } catch (err) {
      if (timer) clearTimeout(timer);
      const msg = err?.message || String(err);
      lastError = `${model}: ${msg}`;
      // Lanjut ke model berikutnya dalam rantai free-tier jika 429 / 503 / 404 / timeout
      console.warn(`[geminiRemediation] Model ${model} gagal, mencoba fallback berikutnya:`, msg.slice(0, 180));
    }
  }

  return {
    ok: false,
    reason: lastError,
    items: new Map(),
    modelUsed: null,
  };
}

/**
 * Memperkaya seluruh daftar temuan scan secara hemat kuota:
 * 1. Cek remediation_caches terlebih dahulu (1 kueri Prisma findMany).
 * 2. Jika GEMINI_API_KEY aktif, kumpulkan seluruh temuan yang belum memiliki cache Gemini asli
 *    dan kirim dalam SATU Single-Batch request (TIDAK pernah loop panggilan API!).
 * 3. Simpan hasil Gemini kembali ke remediation_caches untuk mempercepat scan berikutnya.
 * 4. Jika Gemini tidak tersedia / terkena 429, gunakan owaspFallbackDictionary.js secara mulus (NFR Reliability).
 */
export async function enrichFindingsWithRemediation(
  findings,
  { projectContext = {}, forceGemini = false, onStage } = {}
) {
  if (!Array.isArray(findings) || findings.length === 0) {
    return {
      enriched: [],
      stats: {
        llmSource: 'FALLBACK',
        llmModelUsed: 'owaspFallbackDictionary.js',
        cacheHitCount: 0,
        geminiCallCount: 0,
        fallbackCount: 0,
        fallbackReason: null,
        latencyMs: 0,
      },
    };
  }

  const cacheKeys = Array.from(new Set(findings.map((f) => `${f.rule_code}:${f.status_badge}`)));
  const cacheRows = await prisma.remediationCache.findMany({
    where: { cache_key: { in: cacheKeys } },
  });
  const cacheMap = new Map(cacheRows.map((row) => [row.cache_key, row]));

  const geminiAvailable = isGeminiConfigured();
  const pendingForGemini = [];
  const preResolved = new Array(findings.length).fill(null);

  let cacheHitCount = 0;

  for (let i = 0; i < findings.length; i += 1) {
    const f = findings[i];
    const cacheKey = `${f.rule_code}:${f.status_badge}`;
    const cached = cacheMap.get(cacheKey);
    const hasTrueGeminiCache = Boolean(cached && cached.model_used && cached.model_used !== 'fallback-seed');
    const isFileSpecificSast = isFileSpecificSastFinding(f);

    // Temuan SAST yang spesifik nama file/baris tidak memakai cache global lintas proyek
    // agar nama file proyek sebelumnya tidak bocor ke AI Fix Prompt proyek lain.
    if (!forceGemini && !isFileSpecificSast && hasTrueGeminiCache) {
      cacheHitCount += 1;
      preResolved[i] = {
        plain_explanation: cached.plain_explanation,
        recommendation: cached.recommendation,
        ai_fix_prompt: personalizeSastPrompt(f, cached.ai_fix_prompt),
        llm_source: 'CACHE',
      };
    } else if (geminiAvailable) {
      pendingForGemini.push({ index: i, finding: f, cacheKey, isFileSpecificSast });
    }
  }

  if (cacheHitCount > 0) {
    onStage?.({
      stage: 'cache',
      message: `${cacheHitCount} penjelasan diambil dari cache`,
      cacheHitCount,
    });
  }

  let geminiCallCount = 0;
  let geminiModelUsed = null;
  let geminiLatencyMs = 0;
  let fallbackReason = null;
  let geminiItems = new Map();

  if (pendingForGemini.length > 0 && geminiAvailable) {
    onStage?.({
      stage: 'gemini',
      message: `VibeSec Agent menyusun ${pendingForGemini.length} penjelasan & panduan perbaikan...`,
      pendingCount: pendingForGemini.length,
    });

    geminiCallCount = 1; // STRICT SINGLE-BATCH!
    const batchRes = await callGeminiSingleBatch(pendingForGemini, projectContext);

    if (batchRes.ok) {
      geminiModelUsed = batchRes.modelUsed;
      geminiLatencyMs = batchRes.latencyMs;
      geminiItems = batchRes.items;

      // Simpan/perbarui hasil AI ke remediation_caches hanya untuk temuan generik/non-file-spesifik
      // agar prompt yang menyebut nama file proyek tertentu tidak mencemari proyek lain.
      const seenKeysToCache = new Set();
      for (const entry of pendingForGemini) {
        if (entry.isFileSpecificSast) continue;
        const gen = geminiItems.get(entry.index);
        if (!gen || seenKeysToCache.has(entry.cacheKey)) continue;
        seenKeysToCache.add(entry.cacheKey);

        await prisma.remediationCache
          .upsert({
            where: { cache_key: entry.cacheKey },
            update: {
              plain_explanation: gen.plain_explanation,
              recommendation: gen.recommendation,
              ai_fix_prompt: entry.finding.status_badge === 'LULUS' ? null : gen.ai_fix_prompt,
              model_used: geminiModelUsed,
            },
            create: {
              cache_key: entry.cacheKey,
              plain_explanation: gen.plain_explanation,
              recommendation: gen.recommendation,
              ai_fix_prompt: entry.finding.status_badge === 'LULUS' ? null : gen.ai_fix_prompt,
              model_used: geminiModelUsed,
            },
          })
          .catch(() => {});
      }
    } else {
      fallbackReason = batchRes.reason;
    }
  } else if (!geminiAvailable && pendingForGemini.length === 0 && cacheHitCount < findings.length) {
    fallbackReason = 'GEMINI_API_KEY belum diisi di vibesec-server/.env';
  }

  let fallbackCount = 0;
  let geminiFilledCount = 0;

  const enriched = findings.map((f, idx) => {
    if (preResolved[idx]) {
      return { ...f, ...preResolved[idx] };
    }

    const gen = geminiItems.get(idx);
    if (gen) {
      geminiFilledCount += 1;
      return {
        ...f,
        plain_explanation: gen.plain_explanation,
        recommendation: gen.recommendation,
        ai_fix_prompt: personalizeSastPrompt(f, gen.ai_fix_prompt),
        llm_source: 'GEMINI',
      };
    }

    // Fallback mulus ke kamus lokal (NFR Reliability — Figma 16)
    // Untuk temuan SAST spesifik file, selalu ambil template generik owaspFallbackDictionary
    // (bukan cache DB yang mungkin berisi nama file proyek lama) lalu sisipkan file_path:line_number.
    fallbackCount += 1;
    const cacheKey = `${f.rule_code}:${f.status_badge}`;
    const seededCache = isFileSpecificSastFinding(f) ? null : cacheMap.get(cacheKey);
    const dict = getFallbackRemediation(f.rule_code, f.status_badge);

    return {
      ...f,
      plain_explanation: seededCache?.plain_explanation || dict.plain_explanation,
      recommendation: seededCache?.recommendation || dict.recommendation,
      ai_fix_prompt: personalizeSastPrompt(f, seededCache?.ai_fix_prompt || dict.ai_fix_prompt),
      llm_source: 'FALLBACK',
    };
  });

  let llmSource = 'FALLBACK';
  if (geminiFilledCount > 0) llmSource = 'GEMINI';
  else if (cacheHitCount > 0 && fallbackCount === 0) llmSource = 'CACHE';

  const llmModelUsed =
    geminiModelUsed ||
    (llmSource === 'CACHE'
      ? cacheRows.find((r) => r.model_used && r.model_used !== 'fallback-seed')?.model_used ||
        'remediation_caches'
      : 'owaspFallbackDictionary.js');

  return {
    enriched,
    stats: {
      llmSource,
      llmModelUsed,
      cacheHitCount,
      geminiCallCount,
      fallbackCount,
      fallbackReason,
      latencyMs: geminiLatencyMs,
    },
  };
}
