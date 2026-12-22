# vibesec-agent

Local Hybrid **DAST & SAST** CLI agent for **VibeSec** ([vibesec.tifpsdku.com](https://vibesec.tifpsdku.com)) — audit keamanan aplikasi web `localhost` berbasis **OWASP Top 10**.

## Penggunaan Cepat (`npx`)

Tidak perlu clone repository. Cukup buat sesi audit di Dashboard VibeSec untuk mendapatkan **Session Token** sekali pakai (berlaku 10 menit), lalu jalankan di laptop tempat aplikasi `localhost` kamu berjalan:

```bash
# Mode Pure DAST (Black-Box)
npx -y vibesec-agent@latest --token VS-XXXX-XXXX --server https://vibesec.tifpsdku.com

# Mode Hybrid (DAST + Local SAST dengan path folder proyek)
npx -y vibesec-agent@latest --token VS-XXXX-XXXX --dir ./my-project --server https://vibesec.tifpsdku.com

# Mode Hybrid dengan dialog pemilihan folder OS (Windows Explorer / macOS Finder)
npx -y vibesec-agent@latest --token VS-XXXX-XXXX --pick-dir --server https://vibesec.tifpsdku.com
```

## Opsi CLI

| Flag | Keterangan |
| :--- | :--- |
| `--token, -t <TOKEN>` | Session token sekali pakai dari Dashboard VibeSec (wajib) |
| `--server, -s <URL>` | URL server VibeSec (default: `http://localhost:4000`) |
| `--dir, -d <PATH>` | Path folder proyek lokal untuk Local SAST (opsional) |
| `--pick-dir` | Buka dialog File Explorer OS untuk memilih folder proyek lokal |
| `--force-dir` | Lewati pemeriksaan kecocokan folder SAST vs target localhost |
| `--help, -h` | Tampilkan bantuan penggunaan |

## Prinsip Keamanan & Privasi

- **Strict Localhost Only:** hanya mengizinkan `localhost`, `127.0.0.1`, atau `[::1]` (dilindungi Origin Guard & Playwright Route Lock).
- **Zero-Upload Local SAST:** analisis AST (`@babel/parser`), Regex, dan Shannon Entropy (`H(X) > 4.5`) berjalan 100% lokal di perangkatmu; `node_modules`, `vendor`, `.git`, `dist`, `build`, dan file biner dilewati otomatis. Hanya potongan ±4 baris tersensor yang dikirim ke server.
- **Secret Masking Wajib:** seluruh API Key / token rahasia otomatis disensor (`AIzaSyD...xYz9`) sebelum keluar dari perangkat.
- **Action Blacklist:** melindungi tombol destruktif (`logout`, `keluar`, `delete`, `hapus`, `reset`) agar tidak pernah diklik saat crawling.
- **Chrome / Edge Auto-Fallback:** otomatis memanfaatkan Google Chrome atau Microsoft Edge yang sudah terpasang jika Chromium Playwright belum diunduh.

## Prasyarat

- Node.js `>= 18.0.0`
- Google Chrome, Microsoft Edge, atau Chromium Playwright (`npx playwright install chromium`)

## Lisensi

MIT — [https://github.com/SyaefulEffendi/vibesec](https://github.com/SyaefulEffendi/vibesec)
