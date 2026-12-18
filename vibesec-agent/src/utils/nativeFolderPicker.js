import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const WINDOWS_PICKER_SCRIPT = [
  'Add-Type -AssemblyName System.Windows.Forms',
  '[System.Windows.Forms.Application]::EnableVisualStyles()',
  '$owner = New-Object System.Windows.Forms.Form',
  '$owner.TopMost = $true',
  '$dlg = New-Object System.Windows.Forms.OpenFileDialog',
  "$dlg.Title = 'VibeSec — Pilih Folder Proyek Lokal untuk Local SAST'",
  '$dlg.ValidateNames = $false',
  '$dlg.CheckFileExists = $false',
  '$dlg.CheckPathExists = $true',
  "$dlg.FileName = 'Pilih Folder Ini'",
  'if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) {',
  '  [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)',
  '  Write-Output (Split-Path -Parent $dlg.FileName)',
  '}',
  '$owner.Dispose()',
].join('; ');

/**
 * Membuka dialog pemilihan folder bawaan sistem operasi (Windows Explorer / macOS Finder / Linux Zenity)
 * untuk mendapatkan path folder absolut asli secara aman.
 */
export async function pickNativeProjectFolder() {
  try {
    if (process.platform === 'win32') {
      const { stdout } = await execFileAsync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-STA', '-Command', WINDOWS_PICKER_SCRIPT],
        { timeout: 120_000, windowsHide: true }
      );
      const selected = String(stdout || '').trim();
      if (!selected) return { ok: true, cancelled: true, path: null };
      const resolved = path.resolve(selected);
      const stat = await fs.stat(resolved).catch(() => null);
      if (!stat?.isDirectory()) {
        return { ok: false, cancelled: false, path: null, error: 'Path yang dipilih bukan folder valid.' };
      }
      return { ok: true, cancelled: false, path: resolved };
    }

    if (process.platform === 'darwin') {
      const { stdout } = await execFileAsync(
        'osascript',
        ['-e', 'POSIX path of (choose folder with prompt "VibeSec — Pilih Folder Proyek Lokal untuk Local SAST")'],
        { timeout: 120_000 }
      );
      const selected = String(stdout || '').trim();
      if (!selected) return { ok: true, cancelled: true, path: null };
      return { ok: true, cancelled: false, path: path.resolve(selected) };
    }

    // Linux (zenity -> fallback kdialog)
    try {
      const { stdout } = await execFileAsync(
        'zenity',
        ['--file-selection', '--directory', '--title=VibeSec — Pilih Folder Proyek Lokal'],
        { timeout: 120_000 }
      );
      const selected = String(stdout || '').trim();
      if (!selected) return { ok: true, cancelled: true, path: null };
      return { ok: true, cancelled: false, path: path.resolve(selected) };
    } catch (zenErr) {
      if (zenErr?.code === 1) return { ok: true, cancelled: true, path: null };
      const { stdout } = await execFileAsync(
        'kdialog',
        ['--getexistingdirectory', process.cwd(), '--title', 'VibeSec — Pilih Folder Proyek Lokal'],
        { timeout: 120_000 }
      );
      const selected = String(stdout || '').trim();
      if (!selected) return { ok: true, cancelled: true, path: null };
      return { ok: true, cancelled: false, path: path.resolve(selected) };
    }
  } catch (err) {
    if (err?.code === 1 || /User canceled/i.test(String(err?.stderr || ''))) {
      return { ok: true, cancelled: true, path: null };
    }
    return {
      ok: false,
      cancelled: false,
      path: null,
      error: err?.message || 'Gagal membuka dialog pemilihan folder OS.',
    };
  }
}
