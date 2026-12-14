import { AlertTriangle, ArrowUpRight, Ban, Check, Loader2, RotateCw, Zap } from 'lucide-react';
import { Card } from '../ui/Card';
import { StatusBadge } from '../ui/StatusBadge';

/**
 * Figma 16 — 3 State Akhir Scan:
 * 1. GeneratingReportCard (status GENERATING_REPORT)
 * 2. FailedScanCard (status FAILED / Crash Detector)
 * 3. FallbackNoticeCard (banner & tombol "Tulis ulang dengan Gemini" saat memakai kamus lokal)
 */

export function GeneratingReportCard({ project, session, liveState }) {
  const remediationDetail =
    liveState?.progress?.remediation?.detail ||
    'Menghitung skor keamanan & menyusun penjelasan ramah pemula...';
  const totalCount =
    (liveState?.counts?.warning || 0) +
    (liveState?.counts?.info || 0) +
    (liveState?.counts?.pass || 0);

  return (
    <Card className="mx-auto max-w-[480px] space-y-4 p-7">
      <div className="flex items-center gap-3">
        <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-[10px] bg-[#6C5CE7] text-white">
          <Zap className="h-5 w-5" aria-hidden="true" />
        </span>
        <div className="min-w-0">
          <h1 className="text-[19px] font-bold text-[#191A23]">Menyusun laporan</h1>
          <p className="text-[12.5px] text-[#5C5E6B]">
            {project?.projectName || 'Proyek'}, scan #{session?.scanNumber || 1}
          </p>
        </div>
      </div>

      <ol className="space-y-3 pt-1">
        <li className="flex items-start gap-3">
          <span className="mt-0.5 flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full bg-[#B9FF66] text-[#191A23]">
            <Check className="h-3.5 w-3.5 stroke-[3]" aria-hidden="true" />
          </span>
          <div>
            <p className="text-[14px] font-semibold text-[#191A23]">
              Agent mengirim {totalCount || 'hasil'} pemeriksaan OWASP
            </p>
            <p className="text-[12px] text-[#5C5E6B]">Secret sudah disensor sebelum dikirim.</p>
          </div>
        </li>

        <li className="flex items-start gap-3">
          <span className="mt-0.5 flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full bg-[#B9FF66] text-[#191A23]">
            <Check className="h-3.5 w-3.5 stroke-[3]" aria-hidden="true" />
          </span>
          <div>
            <p className="text-[14px] font-semibold text-[#191A23]">
              Skor keamanan & deduplikasi penalti dihitung
            </p>
            <p className="font-mono text-[11.5px] text-[#5C5E6B]">{remediationDetail}</p>
          </div>
        </li>

        <li className="flex items-start gap-3">
          <span className="mt-0.5 flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full border-2 border-[#191A23] bg-[#B9FF66] text-[#191A23]">
            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
          </span>
          <div>
            <p className="text-[14px] font-semibold text-[#191A23]">
              Gemini menyusun penjelasan & AI Fix Prompt
            </p>
            <p className="text-[12px] text-[#5C5E6B]">
              Satu panggilan single-batch (cache-first), biasanya selesai dalam 3–6 detik.
            </p>
          </div>
        </li>
      </ol>

      <div className="h-2.5 w-full overflow-hidden rounded-full bg-[#D9DAE0]">
        <div className="h-full w-3/4 rounded-full bg-[#B9FF66] transition-all duration-500" />
      </div>
    </Card>
  );
}

export function FailedScanCard({ project, session, findingsCount = 0, onViewPartial, onRetryScan }) {
  return (
    <Card className="mx-auto max-w-[500px] space-y-4 border-[2.5px] p-7">
      <div className="flex items-center gap-3">
        <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-[10px] border-2 border-[#191A23] bg-[#191A23] text-white">
          <Ban className="h-5 w-5 text-[#FE6B6B]" aria-hidden="true" />
        </span>
        <div>
          <h1 className="text-[19px] font-bold text-[#191A23]">Scan dihentikan</h1>
          <p className="text-[12.5px] text-[#5C5E6B]">
            Server lokal berhenti merespons ({project?.targetUrl})
          </p>
        </div>
      </div>

      <p className="text-[13.5px] leading-relaxed text-[#191A23]">
        {session?.errorMessage ||
          'Server lokal mengembalikan HTTP 500 berturut-turut atau menolak koneksi saat diuji. VibeSec berhenti secara otomatis agar laptopmu tidak terbebani.'}
      </p>

      <div className="space-y-2.5 rounded-[12px] bg-[#F6F6F8] p-4">
        <p className="text-[13px] font-semibold text-[#191A23]">
          {findingsCount > 0
            ? `Hasil sementara tersimpan: ${findingsCount} pemeriksaan`
            : 'Crash Detector aktif melindungi server lokal'}
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge status="PERINGATAN" />
          <span className="text-[12px] text-[#191A23]">
            Error handling: cek log terminal server lokal sebelum memindai ulang
          </span>
        </div>
      </div>

      <p className="text-[12px] text-[#5C5E6B]">
        Scan yang gagal <strong>tidak mengurangi kuota harian</strong>.
      </p>

      <div className="flex flex-wrap items-center gap-3 pt-1">
        {findingsCount > 0 && onViewPartial && (
          <button
            type="button"
            onClick={onViewPartial}
            className="inline-flex items-center gap-2 rounded-[12px] bg-[#191A23] px-4 py-2.5 text-[13px] font-semibold text-white shadow-[4px_4px_0px_0px_#B9FF66] cursor-pointer"
          >
            <ArrowUpRight className="h-4 w-4 text-[#B9FF66]" aria-hidden="true" />
            <span>Lihat hasil sementara</span>
          </button>
        )}
        <button
          type="button"
          onClick={onRetryScan}
          className="inline-flex items-center gap-2 rounded-[12px] border-2 border-[#191A23] bg-white px-4 py-2.5 text-[13px] font-semibold text-[#191A23] hover:bg-[#F6F6F8] cursor-pointer"
        >
          <RotateCw className="h-4 w-4" aria-hidden="true" />
          <span>Ulangi scan</span>
        </button>
      </div>
    </Card>
  );
}

export function FallbackNoticeCard({
  geminiConfigured,
  retrying,
  retryError,
  retrySuccess,
  onRetryGemini,
}) {
  return (
    <div className="rounded-[18px] border-2 border-[#191A23] bg-white p-5 shadow-[5px_5px_0px_0px_#191A23] no-print">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-[#191A23]" aria-hidden="true" />
          <div className="space-y-1">
            <p className="text-[14.5px] font-bold text-[#191A23]">
              Penjelasan dibuat dari template lokal (owaspFallbackDictionary.js)
            </p>
            <p className="max-w-2xl text-[12.5px] leading-relaxed text-[#5C5E6B]">
              {geminiConfigured
                ? 'Gemini sedang terkena batas pemakaian (429) atau gangguan sementara saat scan selesai. Skor dan seluruh temuan DAST tetap 100% akurat, hanya penjelasannya lebih umum.'
                : 'GEMINI_API_KEY belum diisi di vibesec-server/.env, sehingga VibeSec memakai kamus remediasi OWASP lokal otomatis. Skor dan seluruh temuan tetap 100% akurat.'}
            </p>
            {retryError && (
              <p className="font-mono text-[11.5px] font-semibold text-[#FE6B6B]">{retryError}</p>
            )}
            {retrySuccess && (
              <p className="font-mono text-[11.5px] font-semibold text-[#191A23]">{retrySuccess}</p>
            )}
          </div>
        </div>

        <div className="flex flex-col items-end gap-1.5">
          <button
            type="button"
            disabled={retrying}
            onClick={onRetryGemini}
            className="inline-flex items-center gap-2 rounded-[12px] border-2 border-[#191A23] bg-white px-4 py-2.5 text-[13px] font-semibold text-[#191A23] shadow-[3px_3px_0px_0px_#B9FF66] hover:bg-[#F6F6F8] cursor-pointer disabled:opacity-60"
          >
            {retrying ? (
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
            ) : (
              <Zap className="h-4 w-4 text-[#6C5CE7]" aria-hidden="true" />
            )}
            <span>{retrying ? 'Memanggil Gemini...' : 'Tulis ulang dengan Gemini'}</span>
          </button>
          <span className="text-[11px] text-[#5C5E6B]">
            1 panggilan single-batch · bisa dicoba kapan saja
          </span>
        </div>
      </div>
    </div>
  );
}
