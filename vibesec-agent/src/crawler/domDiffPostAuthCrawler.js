import { isLocalhostUrl } from '../guards/originGuard.js';
import {
  clearHighlight,
  highlightDomElement,
  updateStatusBanner,
} from './boundingBoxOverlay.js';
import { captureDomSignatures, normalizeRoutePattern } from './bfsPreAuthCrawler.js';

/**
 * Action Blacklist ketat sesuai PRD v2.1.0 Aturan #6:
 * Mencegah Playwright mengklik elemen logout/keluar/delete/hapus/remove/destroy/reset
 * agar sesi login tidak terputus dan data pengguna tidak terhapus.
 */
const STRICT_BLACKLIST_REGEX =
  /\b(logout|log[\s_-]?out|keluar|sign[\s_-]?out|signout|delete|hapus|remove|destroy)\b/i;
const RESET_WORD_REGEX = /\breset\b/i;
const SAFE_RESET_LINK_REGEX = /^\/?(reset[-_](password|pass|demo)|forgot[-_]password)(\?|$|\/)/i;

export function isBlacklistedElement({
  tag = '',
  text = '',
  id = '',
  name = '',
  href = '',
  rawHref = '',
  className = '',
  ariaLabel = '',
} = {}) {
  const combined = `${text} ${id} ${name} ${href} ${rawHref} ${className} ${ariaLabel}`;
  if (STRICT_BLACKLIST_REGEX.test(combined)) return true;

  if (RESET_WORD_REGEX.test(combined)) {
    const checkHref = rawHref || href || '';
    let pathname = checkHref;
    try {
      if (/^https?:\/\//i.test(checkHref)) pathname = new URL(checkHref).pathname;
    } catch {
      // keep raw
    }
    const isSafeGetResetPage =
      (!tag || tag === 'a') && Boolean(checkHref) && SAFE_RESET_LINK_REGEX.test(pathname);
    if (!isSafeGetResetPage) return true;
  }

  return false;
}

/**
 * Fase 2 — Post-Auth Crawling:
 * 1. DOM Tree Diffing: ΔT = T_post \ T_pre
 * 2. Auto-Hover Dropdown (page.hover()) untuk membuka menu profil/pengaturan tersembunyi
 * 3. Action Blacklist Protection (melewati Keluar/Logout/Hapus/Delete)
 * 4. Mengumpulkan daftar halaman & form privat pasca-login (untuk uji Bypass A01 & Injection A03)
 */
export async function runDomDiffPostAuthCrawl({
  page,
  targetUrl,
  preAuthUrls = [],
  preAuthDomSignatures = new Set(),
  shouldStop = () => false,
  onProgress,
  onLog,
  onBlacklistSkip,
}) {
  const baseOrigin = new URL(targetUrl).origin;
  const preAuthPatterns = new Set(preAuthUrls.map(normalizeRoutePattern));
  const visitedPostPatterns = new Set();

  const privatePageUrls = [];
  const postAuthForms = [];
  const domDiffElements = [];
  const blacklistSkipped = [];

  await updateStatusBanner(
    page,
    'Overlay VibeSec: fase 2 post-auth, DOM diff + auto-hover',
    'menganalisis ΔT'
  );

  // 1. Hitung DOM Tree Diffing pada halaman pasca-login saat ini (ΔT = T_post \ T_pre)
  const postItems = await captureDomSignatures(page);
  for (const item of postItems) {
    if (!preAuthDomSignatures.has(item.signature)) {
      domDiffElements.push(item);
    }
  }

  onLog?.({
    level: 'success',
    message: `DOM diff ΔT = +${domDiffElements.length} elemen baru terdeteksi setelah login`,
  });

  // 2. Auto-Hover Dropdown di Navbar (FR-DAST-04 #2)
  const dropdownSelectors = [
    '#user-menu',
    '.navbar-dropdown',
    '.dropdown-toggle',
    '[aria-haspopup="menu"]',
    '[aria-haspopup="true"]',
    'header button',
    'nav button',
  ];

  const discoveredLinks = new Set();
  const currentUrl = page.url().split('#')[0];
  if (isLocalhostUrl(currentUrl) && !preAuthPatterns.has(normalizeRoutePattern(currentUrl))) {
    discoveredLinks.add(currentUrl);
  }

  for (const sel of dropdownSelectors) {
    if (shouldStop()) break;
    try {
      const handle = await page.$(sel);
      if (!handle) continue;

      const meta = await handle.evaluate((el) => {
        if (el.closest('[data-vibesec-hovered="1"]')) {
          return { alreadyHovered: true };
        }
        el.setAttribute('data-vibesec-hovered', '1');
        return {
          alreadyHovered: false,
          tag: el.tagName.toLowerCase(),
          text: (el.innerText || el.textContent || '').trim(),
          id: el.id || '',
          name: el.getAttribute('name') || '',
          className: typeof el.className === 'string' ? el.className : '',
          ariaLabel: el.getAttribute('aria-label') || '',
        };
      });

      if (meta.alreadyHovered) continue;

      if (isBlacklistedElement(meta)) {
        blacklistSkipped.push(sel);
        onBlacklistSkip?.(sel);
        continue;
      }

      await highlightDomElement(page, sel, {
        label: sel,
        sublabel: 'Auto-Hover dropdown menu',
      });
      await handle.hover({ timeout: 2000 }).catch(() => {});
      await page.waitForTimeout(260);

      onLog?.({
        level: 'info',
        message: `auto-hover → ${sel}`,
      });

      // Kumpulkan tautan baru yang muncul di dropdown
      const revealedLinks = await page.evaluate(() => {
        const out = [];
        document.querySelectorAll('a[href]').forEach((a) => {
          if (a.closest('[data-vibesec-ignore="true"]')) return;
          const r = a.getBoundingClientRect();
          if (r.width === 0 && r.height === 0) return;
          out.push({
            href: a.href,
            rawHref: a.getAttribute('href') || '',
            text: (a.innerText || a.textContent || '').trim().slice(0, 60),
            id: a.id || '',
            className: typeof a.className === 'string' ? a.className : '',
          });
        });
        return out;
      });

      for (const link of revealedLinks) {
        if (!link.href || !link.href.startsWith(baseOrigin)) continue;
        if (isBlacklistedElement(link)) {
          const skipLabel = link.rawHref ? `a[href="${link.rawHref}"]` : link.text;
          if (!blacklistSkipped.includes(skipLabel)) {
            blacklistSkipped.push(skipLabel);
            onBlacklistSkip?.(skipLabel);
          }
          continue;
        }
        const clean = link.href.split('#')[0];
        if (!preAuthPatterns.has(normalizeRoutePattern(clean))) {
          discoveredLinks.add(clean);
        }
      }
    } catch {
      // Lanjut ke kandidat dropdown berikutnya
    }
  }

  await clearHighlight(page);

  // Tambahkan halaman privat dari tautan ΔT lainnya
  for (const el of domDiffElements) {
    if (el.tag === 'a' && el.href) {
      if (isBlacklistedElement(el)) {
        const skipLabel = `a[href="${el.href}"]`;
        if (!blacklistSkipped.includes(skipLabel)) {
          blacklistSkipped.push(skipLabel);
          onBlacklistSkip?.(skipLabel);
        }
        continue;
      }
      try {
        const resolved = new URL(el.href, baseOrigin).href.split('#')[0];
        if (resolved.startsWith(baseOrigin) && !preAuthPatterns.has(normalizeRoutePattern(resolved))) {
          discoveredLinks.add(resolved);
        }
      } catch {
        // noop
      }
    }
  }

  const privateQueue = Array.from(discoveredLinks).slice(0, 10);

  for (let idx = 0; idx < privateQueue.length; idx += 1) {
    if (shouldStop()) break;
    const privUrl = privateQueue[idx];
    const pattern = normalizeRoutePattern(privUrl);
    if (visitedPostPatterns.has(pattern)) continue;
    visitedPostPatterns.add(pattern);

    const percent = Math.round(((idx + 1) / Math.max(1, privateQueue.length)) * 100);

    try {
      if (page.url().split('#')[0] !== privUrl) {
        await page.goto(privUrl, { waitUntil: 'domcontentloaded', timeout: 10_000 });
        await page.waitForTimeout(350);
      }
    } catch {
      continue;
    }

    privatePageUrls.push(privUrl);

    await updateStatusBanner(
      page,
      `Overlay VibeSec: fase 2 post-auth (${percent}%)`,
      new URL(privUrl).pathname
    );

    // Identifikasi tombol blacklist di halaman privat (misal tombol Hapus/Delete) tanpa mengkliknya
    const pageInspect = await page.evaluate(() => {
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
          });
        });
        forms.push({
          selector: formSelector,
          action: form.getAttribute('action') || '',
          method: (form.getAttribute('method') || 'GET').toUpperCase(),
          fields,
        });
      });

      const buttons = [];
      document.querySelectorAll('button, a').forEach((el) => {
        if (el.closest('[data-vibesec-ignore="true"]')) return;
        buttons.push({
          tag: el.tagName.toLowerCase(),
          text: (el.innerText || el.textContent || '').trim().slice(0, 48),
          id: el.id || '',
          name: el.getAttribute('name') || '',
          href: el.getAttribute('href') || '',
          className: typeof el.className === 'string' ? el.className.trim() : '',
        });
      });

      return { forms, buttons };
    });

    for (const btn of pageInspect.buttons) {
      if (isBlacklistedElement(btn)) {
        const tagDesc = btn.href
          ? `${btn.tag}[href="${btn.href}"]`
          : btn.className
            ? `${btn.tag}.${btn.className.split(/\s+/)[0]}`
            : `${btn.tag}(${btn.text})`;
        if (!blacklistSkipped.includes(tagDesc)) {
          blacklistSkipped.push(tagDesc);
          onBlacklistSkip?.(tagDesc);
        }
      }
    }

    for (const f of pageInspect.forms) {
      postAuthForms.push({ pageUrl: privUrl, phase: 'POST_AUTH', ...f });
      for (const field of f.fields.slice(0, 4)) {
        if (shouldStop()) break;
        await highlightDomElement(page, field.selector, {
          label: field.selector,
          sublabel: 'Post-Auth DOM Diff target',
        });
        onProgress?.({
          percent,
          currentUrl: privUrl,
          currentElement: field.selector,
          domDiffCount: domDiffElements.length,
          blacklistSkipped: blacklistSkipped.length,
        });
        await page.waitForTimeout(120);
      }
    }

    onProgress?.({
      percent,
      currentUrl: privUrl,
      currentElement: new URL(privUrl).pathname,
      domDiffCount: domDiffElements.length,
      blacklistSkipped: blacklistSkipped.length,
    });
  }

  await clearHighlight(page);

  return {
    privatePageUrls,
    postAuthForms,
    domDiffElements,
    blacklistSkipped,
  };
}
