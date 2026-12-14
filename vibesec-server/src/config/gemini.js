import { GoogleGenAI } from '@google/genai';

const DEFAULT_FREE_MODELS = ['gemini-3.5-flash-lite', 'gemini-3.5-flash'];

export function getGeminiModelChain() {
  const raw = process.env.GEMINI_MODELS || '';
  const parsed = raw
    .split(',')
    .map((m) => m.trim())
    .filter(Boolean);
  return parsed.length > 0 ? parsed : DEFAULT_FREE_MODELS;
}

export function isGeminiConfigured() {
  return Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim());
}

let cachedClient = null;

export function getGeminiClient() {
  if (!isGeminiConfigured()) return null;
  if (!cachedClient) {
    cachedClient = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY.trim() });
  }
  return cachedClient;
}
