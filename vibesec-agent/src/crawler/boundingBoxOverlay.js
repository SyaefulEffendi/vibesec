/**
 * Visual Bounding Box Overlay & Interactive Login Pause Banner (FR-DAST-01 & FR-DAST-03).
 * Menyuntikkan #vibesec-overlay langsung ke halaman Chromium target tanpa mengubah perilaku aplikasi.
 */

export async function ensureOverlayInjected(page) {
  await page.evaluate(() => {
    if (document.getElementById('vibesec-overlay')) return;

    const root = document.createElement('div');
    root.id = 'vibesec-overlay';
    root.setAttribute('data-vibesec-ignore', 'true');
    root.style.cssText =
      'position:fixed;inset:0;pointer-events:none;z-index:2147483645;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;';

    // Top dark status bar (Figma 02 & 04)
    const statusBar = document.createElement('div');
    statusBar.id = 'vibesec-status-bar';
    statusBar.style.cssText =
      'position:fixed;top:0;left:0;right:0;background:#191A23;color:#B9FF66;padding:8px 16px;font-size:12px;font-weight:700;display:flex;align-items:center;justify-content:space-between;border-bottom:2px solid #B9FF66;box-shadow:0 4px 12px rgba(0,0,0,0.22);pointer-events:none;z-index:2147483647;';

    const statusLeft = document.createElement('span');
    statusLeft.id = 'vibesec-status-left';
    statusLeft.textContent = 'Overlay VibeSec: menginisialisasi...';

    const statusRight = document.createElement('span');
    statusRight.id = 'vibesec-status-right';
    statusRight.style.cssText = 'color:#9A9CA8;font-weight:400;';

    statusBar.appendChild(statusLeft);
    statusBar.appendChild(statusRight);

    // Moving Acid Lime bounding box (Figma 01 & 02)
    const bbox = document.createElement('div');
    bbox.id = 'vibesec-bbox';
    bbox.style.cssText =
      'position:fixed;display:none;border:2.5px dashed #B9FF66;background:rgba(185,255,102,0.16);box-shadow:0 0 0 1.5px #191A23;border-radius:4px;transition:all 140ms ease;pointer-events:none;z-index:2147483646;';

    const tag = document.createElement('div');
    tag.id = 'vibesec-bbox-tag';
    tag.style.cssText =
      'position:absolute;left:-2px;top:-24px;background:#B9FF66;color:#191A23;border:1.5px solid #191A23;padding:2px 7px;font-size:10px;font-weight:700;white-space:nowrap;border-radius:3px;';
    bbox.appendChild(tag);

    root.appendChild(statusBar);
    root.appendChild(bbox);
    document.documentElement.appendChild(root);
  });
}

export async function updateStatusBanner(page, leftText, rightText = '') {
  try {
    await ensureOverlayInjected(page);
    await page.evaluate(
      ({ left, right }) => {
        const l = document.getElementById('vibesec-status-left');
        const r = document.getElementById('vibesec-status-right');
        if (l) l.textContent = left;
        if (r) r.textContent = right;
      },
      { left: leftText, right: rightText }
    );
  } catch {
    // Abaikan jika halaman sedang berpindah
  }
}

export async function highlightDomElement(page, selector, { label, sublabel = '' } = {}) {
  try {
    await ensureOverlayInjected(page);
    const rect = await page.evaluate(
      ({ sel, lbl, sub }) => {
        const el = document.querySelector(sel);
        const bbox = document.getElementById('vibesec-bbox');
        const tag = document.getElementById('vibesec-bbox-tag');
        if (!el || !bbox || !tag) return null;

        el.scrollIntoView({ behavior: 'instant', block: 'center', inline: 'nearest' });
        const r = el.getBoundingClientRect();
        if (r.width === 0 && r.height === 0) return null;

        bbox.style.display = 'block';
        bbox.style.left = `${Math.max(4, r.left - 4)}px`;
        bbox.style.top = `${Math.max(38, r.top - 4)}px`;
        bbox.style.width = `${r.width + 8}px`;
        bbox.style.height = `${r.height + 8}px`;
        tag.textContent = sub ? `[DOM TARGET: ${lbl || sel}] ${sub}` : `[DOM TARGET: ${lbl || sel}]`;
        return { x: r.left, y: r.top, width: r.width, height: r.height };
      },
      { sel: selector, lbl: label, sub: sublabel }
    );
    return Boolean(rect);
  } catch {
    return false;
  }
}

export async function clearHighlight(page) {
  try {
    await page.evaluate(() => {
      const bbox = document.getElementById('vibesec-bbox');
      if (bbox) bbox.style.display = 'none';
    });
  } catch {
    // noop
  }
}

/**
 * Menampilkan panel jeda interaktif Login Manual di bagian atas jendela Chromium (FR-DAST-03).
 */
export async function showLoginPauseBanner(page) {
  try {
    await clearHighlight(page);
    await ensureOverlayInjected(page);

    await page.evaluate(() => {
      window.__VIBESEC_PAUSE_DECISION__ = null;

      const existing = document.getElementById('vibesec-login-pause');
      if (existing) existing.remove();

      const banner = document.createElement('div');
      banner.id = 'vibesec-login-pause';
      banner.setAttribute('data-vibesec-ignore', 'true');
      banner.style.cssText =
        'position:fixed;top:0;left:0;right:0;background:#B9FF66;color:#191A23;border-bottom:2.5px solid #191A23;padding:12px 20px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;z-index:2147483647;pointer-events:auto;font-family:system-ui,-apple-system,sans-serif;box-shadow:0 6px 20px rgba(0,0,0,0.2);';

      const msg = document.createElement('div');
      msg.style.cssText = 'font-size:13.5px;font-weight:700;line-height:1.4;max-width:680px;';
      msg.textContent =
        '⏸ Pemeriksaan halaman publik selesai. Silakan Login ke aplikasi Anda di bawah, lalu klik tombol [Lanjutkan Pemeriksaan Fase 2].';

      const actions = document.createElement('div');
      actions.style.cssText = 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;';

      const btnContinue = document.createElement('button');
      btnContinue.type = 'button';
      btnContinue.id = 'vibesec-btn-continue';
      btnContinue.textContent = 'Lanjutkan Pemeriksaan Fase 2 ↗';
      btnContinue.style.cssText =
        'background:#191A23;color:#B9FF66;border:2px solid #191A23;border-radius:10px;padding:9px 16px;font-size:13px;font-weight:700;cursor:pointer;';
      btnContinue.onclick = () => {
        window.__VIBESEC_PAUSE_DECISION__ = 'continue';
      };

      const btnSkip = document.createElement('button');
      btnSkip.type = 'button';
      btnSkip.id = 'vibesec-btn-skip';
      btnSkip.textContent = 'Lewati — Aplikasi Tanpa Login';
      btnSkip.style.cssText =
        'background:#FFFFFF;color:#191A23;border:2px solid #191A23;border-radius:10px;padding:9px 14px;font-size:12.5px;font-weight:700;cursor:pointer;';
      btnSkip.onclick = () => {
        window.__VIBESEC_PAUSE_DECISION__ = 'skip';
      };

      actions.appendChild(btnContinue);
      actions.appendChild(btnSkip);
      banner.appendChild(msg);
      banner.appendChild(actions);
      document.documentElement.appendChild(banner);
    });
  } catch {
    // noop
  }
}

export async function removeLoginPauseBanner(page) {
  try {
    await page.evaluate(() => {
      const el = document.getElementById('vibesec-login-pause');
      if (el) el.remove();
      window.__VIBESEC_PAUSE_DECISION__ = null;
    });
  } catch {
    // noop
  }
}
