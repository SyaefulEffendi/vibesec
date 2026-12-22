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
 * Menampilkan panel jeda interaktif Login Manual mengambang di bagian bawah jendela Chromium (FR-DAST-03)
 * agar tidak pernah menutupi navbar/tombol Login di bagian atas website target.
 * Dilengkapi tombol Pindah Atas/Bawah dan Perkecil (collapse) ke sudut kanan bawah.
 */
export async function showLoginPauseBanner(page) {
  try {
    await clearHighlight(page);
    await ensureOverlayInjected(page);

    await page.evaluate(() => {
      window.__VIBESEC_PAUSE_DECISION__ = null;

      // Sembunyikan status bar atas sementara agar navbar website target tidak tertutup sama sekali
      const statusBar = document.getElementById('vibesec-status-bar');
      if (statusBar) statusBar.style.display = 'none';

      const existing = document.getElementById('vibesec-login-pause');
      if (existing) existing.remove();

      let placement = 'bottom'; // 'bottom' | 'top'
      let minimized = false;

      const banner = document.createElement('div');
      banner.id = 'vibesec-login-pause';
      banner.setAttribute('data-vibesec-ignore', 'true');

      const applyBannerLayout = () => {
        if (minimized) {
          banner.style.cssText =
            'position:fixed;bottom:14px;right:14px;left:auto;top:auto;transform:none;background:#191A23;color:#B9FF66;border:2px solid #B9FF66;border-radius:999px;padding:8px 14px;display:flex;align-items:center;gap:10px;z-index:2147483647;pointer-events:auto;font-family:system-ui,-apple-system,sans-serif;box-shadow:0 8px 24px rgba(0,0,0,0.28);';
          fullWrap.style.display = 'none';
          miniWrap.style.display = 'flex';
        } else {
          const verticalPos = placement === 'top' ? 'top:14px;bottom:auto;' : 'bottom:14px;top:auto;';
          banner.style.cssText =
            `position:fixed;${verticalPos}left:50%;right:auto;transform:translateX(-50%);width:min(960px,calc(100vw - 28px));background:#B9FF66;color:#191A23;border:2.5px solid #191A23;border-radius:14px;padding:10px 14px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;z-index:2147483647;pointer-events:auto;font-family:system-ui,-apple-system,sans-serif;box-shadow:0 10px 28px rgba(0,0,0,0.26);`;
          fullWrap.style.display = 'flex';
          miniWrap.style.display = 'none';
          btnMove.textContent = placement === 'bottom' ? '⇅ Pindah ke Atas' : '⇅ Pindah ke Bawah';
        }
      };

      const fullWrap = document.createElement('div');
      fullWrap.style.cssText =
        'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;width:100%;';

      const msg = document.createElement('div');
      msg.style.cssText = 'font-size:12.5px;font-weight:700;line-height:1.4;max-width:460px;';
      msg.textContent =
        '⏸ Jeda Login Manual: silakan masuk ke aplikasimu, lalu klik [Lanjutkan Fase 2].';

      const actions = document.createElement('div');
      actions.style.cssText = 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;';

      const btnContinue = document.createElement('button');
      btnContinue.type = 'button';
      btnContinue.id = 'vibesec-btn-continue';
      btnContinue.textContent = 'Lanjutkan Fase 2 ↗';
      btnContinue.style.cssText =
        'background:#191A23;color:#B9FF66;border:2px solid #191A23;border-radius:9px;padding:7px 13px;font-size:12.5px;font-weight:700;cursor:pointer;';
      btnContinue.onclick = () => {
        window.__VIBESEC_PAUSE_DECISION__ = 'continue';
      };

      const btnSkip = document.createElement('button');
      btnSkip.type = 'button';
      btnSkip.id = 'vibesec-btn-skip';
      btnSkip.textContent = 'Lewati (Tanpa Login)';
      btnSkip.style.cssText =
        'background:#FFFFFF;color:#191A23;border:2px solid #191A23;border-radius:9px;padding:7px 11px;font-size:12px;font-weight:700;cursor:pointer;';
      btnSkip.onclick = () => {
        window.__VIBESEC_PAUSE_DECISION__ = 'skip';
      };

      const btnMove = document.createElement('button');
      btnMove.type = 'button';
      btnMove.id = 'vibesec-btn-move';
      btnMove.style.cssText =
        'background:rgba(255,255,255,0.72);color:#191A23;border:1.5px solid #191A23;border-radius:9px;padding:7px 10px;font-size:11.5px;font-weight:700;cursor:pointer;';
      btnMove.onclick = () => {
        placement = placement === 'bottom' ? 'top' : 'bottom';
        applyBannerLayout();
      };

      const btnMinimize = document.createElement('button');
      btnMinimize.type = 'button';
      btnMinimize.id = 'vibesec-btn-minimize';
      btnMinimize.textContent = '— Perkecil';
      btnMinimize.style.cssText =
        'background:rgba(255,255,255,0.72);color:#191A23;border:1.5px solid #191A23;border-radius:9px;padding:7px 10px;font-size:11.5px;font-weight:700;cursor:pointer;';
      btnMinimize.onclick = () => {
        minimized = true;
        applyBannerLayout();
      };

      actions.appendChild(btnContinue);
      actions.appendChild(btnSkip);
      actions.appendChild(btnMove);
      actions.appendChild(btnMinimize);
      fullWrap.appendChild(msg);
      fullWrap.appendChild(actions);

      // Tampilan ringkas (pill kecil di sudut kanan bawah) saat diperkecil
      const miniWrap = document.createElement('div');
      miniWrap.style.cssText = 'display:none;align-items:center;gap:8px;';

      const miniLabel = document.createElement('span');
      miniLabel.style.cssText = 'font-size:12px;font-weight:700;';
      miniLabel.textContent = '⏸ Jeda Login VibeSec';

      const btnExpand = document.createElement('button');
      btnExpand.type = 'button';
      btnExpand.id = 'vibesec-btn-expand';
      btnExpand.textContent = 'Buka';
      btnExpand.style.cssText =
        'background:#B9FF66;color:#191A23;border:1.5px solid #191A23;border-radius:999px;padding:4px 10px;font-size:11.5px;font-weight:700;cursor:pointer;';
      btnExpand.onclick = () => {
        minimized = false;
        applyBannerLayout();
      };

      miniWrap.appendChild(miniLabel);
      miniWrap.appendChild(btnExpand);

      banner.appendChild(fullWrap);
      banner.appendChild(miniWrap);
      document.documentElement.appendChild(banner);
      applyBannerLayout();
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
      const statusBar = document.getElementById('vibesec-status-bar');
      if (statusBar) statusBar.style.display = 'flex';
      window.__VIBESEC_PAUSE_DECISION__ = null;
    });
  } catch {
    // noop
  }
}
