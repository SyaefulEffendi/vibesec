import { Code2, ShieldCheck } from 'lucide-react';

/**
 * Menampilkan potongan kode sumber (+-4 baris tersensor) untuk temuan Local SAST.
 * Baris bermasalah bertanda `>` disorot jelas tanpa pernah menampilkan nilai secret asli.
 */
export function CodeSnippetBlock({ filePath, lineNumber, codeSnippet }) {
  if (!codeSnippet) return null;

  const lines = String(codeSnippet).split('\n');

  return (
    <div className="overflow-hidden rounded-[12px] border-[1.5px] border-[#191A23] bg-[#12131A] text-white">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#2A2B36] bg-[#191A23] px-3.5 py-2">
        <span className="inline-flex min-w-0 items-center gap-1.5 font-mono text-[11px] font-semibold text-[#B9FF66]">
          <Code2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span className="truncate">
            {filePath || 'Kode Sumber Lokal'}
            {lineNumber ? `:${lineNumber}` : ''}
          </span>
        </span>
        <span className="inline-flex items-center gap-1 rounded-[5px] bg-[#2A2B36] px-2 py-0.5 font-mono text-[9.5px] text-[#D9DAE0]">
          <ShieldCheck className="h-3 w-3 text-[#B9FF66]" aria-hidden="true" />
          <span>±4 baris · tersensor lokal</span>
        </span>
      </div>

      <div className="overflow-x-auto py-2 font-mono text-[11px] leading-[1.6]">
        {lines.map((line, idx) => {
          const isTarget = line.trimStart().startsWith('>');
          return (
            <div
              key={idx}
              className={`whitespace-pre px-3.5 ${
                isTarget
                  ? 'border-l-[3px] border-[#FE6B6B] bg-[#FE6B6B]/18 font-semibold text-[#FFE0E0]'
                  : 'border-l-[3px] border-transparent text-[#C7C9D6]'
              }`}
            >
              {line || ' '}
            </div>
          );
        })}
      </div>
    </div>
  );
}
