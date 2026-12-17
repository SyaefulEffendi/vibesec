import { useEffect, useRef, useState } from 'react';
import { Check, Code2, Copy, X, Zap } from 'lucide-react';
import { CodeSnippetBlock } from './CodeSnippetBlock';
import { OwaspTag } from '../ui/OwaspTag';
import { StatusBadge } from '../ui/StatusBadge';

const TARGET_IDES = ['Cursor', 'Copilot', 'Windsurf', 'Antigravity', 'Claude'];

function legacyCopyText(text) {
  const previousFocus = document.activeElement;
  const field = Object.assign(document.createElement('textarea'), { value: text });
  field.setAttribute('readonly', '');
  field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0';
  document.body.append(field);
  field.select();
  try {
    return document.execCommand('copy');
  } finally {
    field.remove();
    previousFocus?.focus?.({ preventScroll: true });
  }
}

export async function copyTextSafely(text) {
  if (!text) return false;
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback ke execCommand
  }
  return legacyCopyText(text);
}

/**
 * Figma 18 — Modal Prompt Perbaikan AI (1-Click Copy + Toast Status).
 * Memakai elemen native <dialog> (showModal, closedby="any" + fallback pointer) sesuai Modern Web Guidance.
 */
export function AiPromptModal({ open, finding, onClose, onCopied }) {
  const dialogRef = useRef(null);
  const copyTimerRef = useRef(null);
  const lastAnnouncementRef = useRef('');

  const [copyState, setCopyState] = useState('idle'); // 'idle' | 'copied' | 'failed'
  const [liveMessage, setLiveMessage] = useState('');

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open && !dialog.open) {
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  // Fallback light-dismiss hanya pada browser yang belum mendukung closedby="any"
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog || 'closedBy' in HTMLDialogElement.prototype) return undefined;

    const isOutside = (e) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };

    let pressedOutside = false;
    const onDown = (e) => {
      pressedOutside = isOutside(e);
    };
    const onUp = (e) => {
      if (pressedOutside && isOutside(e)) dialog.close();
    };

    dialog.addEventListener('pointerdown', onDown);
    dialog.addEventListener('pointerup', onUp);
    return () => {
      dialog.removeEventListener('pointerdown', onDown);
      dialog.removeEventListener('pointerup', onUp);
    };
  }, []);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  async function handleCopy() {
    if (!finding?.ai_fix_prompt) return;
    if (copyTimerRef.current) window.clearTimeout(copyTimerRef.current);

    const ok = await copyTextSafely(finding.ai_fix_prompt);
    setCopyState(ok ? 'copied' : 'failed');

    let msg = ok
      ? 'Prompt perbaikan AI berhasil disalin ke clipboard.'
      : 'Gagal menyalin otomatis. Pilih teks prompt secara manual.';
    if (msg === lastAnnouncementRef.current) msg += '\u00A0';
    lastAnnouncementRef.current = msg;
    setLiveMessage(msg);

    if (ok) {
      onCopied?.(finding);
    }

    copyTimerRef.current = window.setTimeout(() => {
      setCopyState('idle');
      setLiveMessage('');
    }, 2600);
  }

  return (
    <dialog
      ref={dialogRef}
      closedby="any"
      aria-labelledby="ai-prompt-modal-title"
      onClose={() => {
        if (dialogRef.current) dialogRef.current.returnValue = '';
        setCopyState('idle');
        setLiveMessage('');
        onClose?.();
      }}
      className="m-auto w-[min(94vw,680px)] max-h-[90vh] overflow-y-auto rounded-[22px] border-[2.5px] border-[#191A23] bg-white p-0 text-[#191A23] shadow-[8px_8px_0px_0px_#191A23]"
    >
      {finding && (
        <div>
          {/* Dark Header */}
          <div className="flex items-center justify-between gap-3 bg-[#191A23] px-6 py-4 text-white">
            <div className="flex items-center gap-2.5">
              <span className="flex h-8 w-8 items-center justify-center rounded-[8px] bg-[#B9FF66] text-[#191A23]">
                <Zap className="h-4 w-4 fill-current" aria-hidden="true" />
              </span>
              <div>
                <h1 id="ai-prompt-modal-title" className="text-[16px] font-bold leading-tight">
                  Prompt Perbaikan AI (1-Click)
                </h1>
                <p className="font-mono text-[11px] text-[#9A9CA8]">
                  {finding.rule_code} · siap tempel ke AI Coding Agent
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={() => dialogRef.current?.close()}
              aria-label="Tutup modal prompt perbaikan"
              className="flex h-9 w-9 items-center justify-center rounded-[10px] border border-[#3A3C4A] bg-[#2A2B36] text-white hover:bg-[#3A3C4A] cursor-pointer"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>

          <div className="space-y-4 p-6">
            {/* Metadata badges */}
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge status={finding.status_badge} />
              <OwaspTag category={finding.owasp_category} />
              <span
                className={`rounded-[6px] border border-[#191A23] px-2 py-1 font-mono text-[10.5px] font-bold ${
                  finding.detection_source === 'SAST'
                    ? 'bg-[#6C5CE7] text-white'
                    : 'bg-[#191A23] text-[#B9FF66]'
                }`}
              >
                {finding.detection_source === 'SAST' ? 'SAST · WHITE-BOX' : 'DAST'}
              </span>
              <span className="rounded-[6px] border border-[#191A23] px-2 py-1 font-mono text-[11px] font-bold">
                {finding.severity}
              </span>
            </div>

            <div>
              <p className="text-[15px] font-bold text-[#191A23]">{finding.check_title}</p>
              {finding.file_path && (
                <p className="mt-1 inline-flex items-center gap-1.5 font-mono text-[11.5px] font-semibold text-[#6C5CE7]">
                  <Code2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>
                    {finding.file_path}
                    {finding.line_number ? `:${finding.line_number}` : ''}
                  </span>
                </p>
              )}
              {(finding.target_url || finding.element_selector) && (
                <p className="mt-1 font-mono text-[11.5px] text-[#5C5E6B] break-all">
                  {finding.target_url || ''}
                  {finding.element_selector ? ` · selector: ${finding.element_selector}` : ''}
                </p>
              )}
            </div>

            {finding.code_snippet && (
              <CodeSnippetBlock
                filePath={finding.file_path}
                lineNumber={finding.line_number}
                codeSnippet={finding.code_snippet}
              />
            )}

            {/* Acid Lime Prompt Container (Figma 05 & 18) */}
            <div className="space-y-3 rounded-[16px] border-2 border-[#191A23] bg-[#B9FF66] p-4 shadow-[4px_4px_0px_0px_#191A23]">
              <div className="flex items-center justify-between gap-2 text-[#191A23]">
                <span className="text-[13.5px] font-bold">
                  Prompt Siap Paste ke Cursor / Copilot / Antigravity
                </span>
                <span className="font-mono text-[11px]">
                  {(finding.ai_fix_prompt || '').length} karakter
                </span>
              </div>

              <div className="rounded-[12px] border-[1.5px] border-[#191A23] bg-white p-3.5">
                <pre className="whitespace-pre-wrap break-words font-mono text-[12px] leading-relaxed text-[#191A23]">
                  {finding.ai_fix_prompt}
                </pre>
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  autoFocus
                  onClick={handleCopy}
                  className="inline-flex flex-1 items-center justify-center gap-2 rounded-[12px] bg-[#191A23] px-5 py-3.5 text-[14px] font-bold text-[#B9FF66] shadow-[3px_3px_0px_0px_#FFFFFF] transition-transform hover:-translate-x-[1px] hover:-translate-y-[1px] cursor-pointer"
                >
                  {copyState === 'copied' ? (
                    <>
                      <Check className="h-4 w-4 stroke-[2.5]" aria-hidden="true" />
                      <span>Prompt Berhasil Disalin!</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-4 w-4" aria-hidden="true" />
                      <span>Salin Prompt Perbaikan AI (1-Click)</span>
                    </>
                  )}
                </button>
              </div>

              <div className="flex flex-wrap gap-1.5 pt-0.5">
                {TARGET_IDES.map((ide) => (
                  <span
                    key={ide}
                    className="rounded-full border border-[#191A23] px-2.5 py-0.5 font-mono text-[10.5px] font-medium text-[#191A23]"
                  >
                    {ide}
                  </span>
                ))}
              </div>
            </div>

            {/* External Live Region Toast (Modern Web Guidance copy-button) */}
            <div
              role="status"
              aria-live="polite"
              className={`rounded-[12px] border-[1.5px] px-4 py-2.5 text-[12.5px] font-semibold transition-opacity duration-200 ${
                liveMessage
                  ? copyState === 'failed'
                    ? 'border-[#FE6B6B] bg-[#FFF5F5] text-[#191A23] opacity-100'
                    : 'border-[#191A23] bg-[#191A23] text-[#B9FF66] opacity-100'
                  : 'pointer-events-none border-transparent bg-transparent py-0 opacity-0'
              }`}
            >
              {liveMessage}
            </div>

            <div className="flex items-center justify-between gap-3 pt-1 text-[12px] text-[#5C5E6B]">
              <span>
                Setelah AI menerapkan perbaikan, klik <strong>Re-Scan Proyek</strong> untuk
                membuktikan skor naik pada halaman <strong>Before vs After</strong>.
              </span>
              <button
                type="button"
                onClick={() => dialogRef.current?.close()}
                className="shrink-0 rounded-[10px] border-2 border-[#191A23] bg-white px-4 py-2 font-semibold text-[#191A23] hover:bg-[#F6F6F8] cursor-pointer"
              >
                Tutup
              </button>
            </div>
          </div>
        </div>
      )}
    </dialog>
  );
}
