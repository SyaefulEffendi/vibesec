import { isLocalhostUrl } from '../guards/originGuard.js';
import {
  clearHighlight,
  highlightDomElement,
  updateStatusBanner,
} from './boundingBoxOverlay.js';
import { isBlacklistedElement } from './domDiffPostAuthCrawler.js';

const MAX_BFS_DEPTH = 2;
const MAX_PRE_AUTH_PAGES = 12;

/**
 * Route Pattern Deduplication (FR-DAST-04 #3):
 * Menyamakan /barang/1, /barang/2 -> /barang/:id agar robot tidak mengulang pola URL dinamis.
 */
export function normalizeRoutePattern(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    const normalizedPath = parsed.pathname
      .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/gi, '/:uuid')
      .replace(/\/\d+(?=\/|$)/g, '/:id')
      .replace(/\/+$/, '') || '/';
    return `${parsed.origin}${normalizedPath}`;
  } catch {
    return rawUrl;
  }
}

/**
 * Mengambil himpunan signature elemen interaktif (T_pre / T_post) pada halaman aktif
 * untuk kebutuhan DOM Tree Diffing (ΔT = T_post \ T_pre).
 */
export async function captureDomSignatures(page) {
  try {
    return await page.evaluate(() => {
      const nodes = document.querySelectorAll('a, button, form, input, textarea, select');
      const items = [];
      for (const el of nodes) {
        if (el.closest('[data-vibesec-ignore="true"]')) continue;
        const rect = el.getBoundingClientRect();
        if (rect.width === 0 && rect.height === 0) continue;

        const tag = el.tagName.toLowerCase();
        const id = el.id ? `#${el.id}` : '';
        const name = el.getAttribute('name') ? `[name="${el.getAttribute('name')}"]` : '';
        const type = el.getAttribute('type') || '';
        const href = el.getAttribute('href') || '';
        const text = (el.innerText || el.textContent || '').trim().slice(0, 48);
        const className = typeof el.className === 'string' ? el.className.trim().slice(0, 60) : '';
        const selector = id
          ? `${tag}${id}`
          : name
            ? `${tag}${name}`
            : href
              ? `${tag}[href="${href}"]`
              : tag;

        const signature = `${tag}|${id}|${name}|${type}|${href}|${text}`;
        items.push({ signature, selector, tag, id: el.id || '', name: el.getAttribute('name') || '', type, href, text, className });
      }
      return items;
    });
  } catch {
    return [];
  }
}

/**
 * Fase 1 — Pre-Auth Web Crawling berbasis Breadth-First Search (BFS d <= 2) (FR-DAST-02).
 */
export async function runBfsPreAuthCrawl({
  page,
  targetUrl,
  shouldStop = () => false,
  onProgress,
  onLog,
}) {
  const startTime = Date.now();
  const baseOrigin = new URL(targetUrl).origin;

  const queue = [{ url: targetUrl, depth: 0 }];
  const visitedPatterns = new Set();
  const visitedUrls = [];
  const discoveredForms = [];
  const preAuthDomSignatures = new Set();
  const discoveredQueryUrls = new Set();
  const pageSnapshots = [];
  let totalElementsHighlighted = 0;

  while (queue.length > 0 && visitedUrls.length < MAX_PRE_AUTH_PAGES) {
    if (shouldStop()) break;

    const current = queue.shift();
    if (!isLocalhostUrl(current.url)) continue;

    const pattern = normalizeRoutePattern(current.url);
    if (visitedPatterns.has(pattern)) continue;
    visitedPatterns.add(pattern);

    try {
      const parsed = new URL(current.url);
      if (parsed.search && parsed.search.length > 1) {
        discoveredQueryUrls.add(current.url);
      }

      await page.goto(current.url, { waitUntil: 'domcontentloaded', timeout: 10_000 });
      await page.waitForTimeout(350);
    } catch (err) {
      onLog?.({
        level: 'warn',
        message: `Gagal membuka ${current.url}: ${err.message}`,
      });
      continue;
    }

    visitedUrls.push(current.url);

    await updateStatusBanner(
      page,
      `Overlay VibeSec: fase 1 pre-auth, BFS d=${current.depth}/${MAX_BFS_DEPTH}`,
      `halaman ${visitedUrls.length}/${MAX_PRE_AUTH_PAGES}`
    );

    const domItems = await captureDomSignatures(page);
    for (const item of domItems) {
      preAuthDomSignatures.add(item.signature);
    }

    // Kumpulkan form, input, dan link dari halaman saat ini
    const pageData = await page.evaluate(() => {
      const forms = [];
      document.querySelectorAll('form').forEach((form, fIdx) => {
        if (form.closest('[data-vibesec-ignore="true"]')) return;
        const formSelector = form.id ? `form#${form.id}` : `form:nth-of-type(${fIdx + 1})`;
        const fields = [];
        form.querySelectorAll('input, textarea').forEach((inp) => {
          const type = (inp.getAttribute('type') || 'text').toLowerCase();
          if (['hidden', 'submit', 'button', 'checkbox', 'radio', 'file'].includes(type)) return;
          const sel = inp.id
            ? `${inp.tagName.toLowerCase()}#${inp.id}`
            : inp.getAttribute('name')
              ? `${inp.tagName.toLowerCase()}[name="${inp.getAttribute('name')}"]`
              : `${formSelector} ${inp.tagName.toLowerCase()}`;
          fields.push({
            selector: sel,
            tag: inp.tagName.toLowerCase(),
            type,
            name: inp.getAttribute('name') || '',
            id: inp.id || '',
            autocomplete: inp.getAttribute('autocomplete') || '',
          });
        });
        forms.push({
          selector: formSelector,
          action: form.getAttribute('action') || '',
          method: (form.getAttribute('method') || 'GET').toUpperCase(),
          hasPasswordInput: Boolean(form.querySelector('input[type="password"]')),
          fields,
        });
      });

      const links = [];
      document.querySelectorAll('a[href]').forEach((a) => {
        if (a.closest('[data-vibesec-ignore="true"]')) return;
        links.push({
          href: a.href,
          rawHref: a.getAttribute('href') || '',
          text: (a.innerText || a.textContent || '').trim().slice(0, 60),
          id: a.id || '',
          className: typeof a.className === 'string' ? a.className : '',
        });
      });

      return { title: document.title || '', forms, links };
    });

    pageSnapshots.push({
      url: current.url,
      depth: current.depth,
      title: pageData.title,
      elementCount: domItems.length,
    });

    // Sorot elemen interaktif dengan kotak lime bergerak (maks 6 elemen/halaman agar tetap cepat <=60s)
    const highlightTargets = domItems
      .filter((el) => ['input', 'textarea', 'form', 'button'].includes(el.tag))
      .slice(0, 6);

    for (let i = 0; i < highlightTargets.length; i += 1) {
      if (shouldStop()) break;
      const target = highlightTargets[i];
      totalElementsHighlighted += 1;
      await highlightDomElement(page, target.selector, {
        label: target.selector,
        sublabel: 'Pre-Auth DOM inspection',
      });
      await updateStatusBanner(
        page,
        `Overlay VibeSec: fase 1 pre-auth, BFS d=${current.depth}/${MAX_BFS_DEPTH}`,
        `elemen ${String(totalElementsHighlighted).padStart(2, '0')} · ${new URL(current.url).pathname}`
      );
      onProgress?.({
        currentUrl: current.url,
        currentElement: target.selector,
        visitedCount: visitedUrls.length,
        elementsCount: totalElementsHighlighted,
      });
      await page.waitForTimeout(110);
    }

    await clearHighlight(page);

    for (const f of pageData.forms) {
      discoveredForms.push({ pageUrl: current.url, phase: 'PRE_AUTH', ...f });
    }

    // Antrikan tautan se-origin untuk kedalaman berikutnya (BFS d <= 2)
    if (current.depth < MAX_BFS_DEPTH) {
      for (const link of pageData.links) {
        if (!link.href || !link.href.startsWith(baseOrigin)) continue;
        const cleanUrl = link.href.split('#')[0];
        if (new URL(cleanUrl).search) {
          discoveredQueryUrls.add(cleanUrl);
        }
        if (isBlacklistedElement({ tag: 'a', ...link })) continue;

        const nextPattern = normalizeRoutePattern(cleanUrl);
        if (!visitedPatterns.has(nextPattern)) {
          queue.push({ url: cleanUrl, depth: current.depth + 1 });
        }
      }
    }
  }

  // Kembali ke halaman login (jika ditemukan) agar pengguna langsung siap login di jeda interaktif
  const loginCandidate = visitedUrls.find((u) => /\/(login|masuk|signin)/i.test(u));
  if (loginCandidate && !shouldStop()) {
    await page.goto(loginCandidate, { waitUntil: 'domcontentloaded', timeout: 8000 }).catch(() => {});
  }

  const durationSec = Math.max(1, Math.round((Date.now() - startTime) / 1000));
  onLog?.({
    level: 'success',
    message: `BFS d<=${MAX_BFS_DEPTH}: ${visitedUrls.length} halaman, ${totalElementsHighlighted} elemen (${durationSec} dtk)`,
  });

  return {
    visitedUrls,
    visitedPatterns: Array.from(visitedPatterns),
    discoveredForms,
    preAuthDomSignatures,
    discoveredQueryUrls: Array.from(discoveredQueryUrls),
    pageSnapshots,
    totalElementsHighlighted,
    durationSec,
  };
}
