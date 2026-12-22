# VibeSec (`vibesec.tifpsdku.com`) — `v3.0.0`

**Sistem Audit Keamanan Aplikasi Web Lokal Hasil AI-Assisted Coding Menggunakan Metode Dual-Mode Pure DAST & Hybrid (DAST + Local SAST) Berbasis OWASP Top 10**

Proyek Tugas Akhir D3 Teknik Informatika — implementasi lengkap sesuai [prd_vibesec.md](./prd_vibesec.md) (`v3.0.0`) dan [ROADMAP.md](./ROADMAP.md) (**34 / 34 Sesi Selesai — 100%**).

- **Mode 1 — Pure DAST (Black-Box):** cukup masukkan URL `localhost` (tanpa perlu memilih folder kode) untuk menguji runtime browser, API backend multi-port, sesi login manual, dan 5 kategori OWASP Top 10.
- **Mode 2 — Hybrid (DAST + Local SAST / White-Box):** cukup tambahkan path folder proyek lokal (`--dir`) agar `vibesec-agent` juga memindai kode sumber secara **100% lokal (Zero-Upload Privacy)** memakai AST (`@babel/parser` DFS), Regex multi-stack, dan Shannon Entropy — menghasilkan laporan hingga ke **nama file, nomor baris, dan potongan ±4 baris tersensor** untuk AI Fix Prompt ultra-presisi!

---

## Ringkasan Hasil Uji Akurasi & Performa (Siap Bab 4 TA)

Pengujian otomatis End-to-End dilakukan pada `vulnerable-test-app` (`http://localhost:3000` + `http://127.0.0.1:5000`) terhadap **10 skenario Ground Truth** (`accuracy_ground_truths`):

| Skenario Uji | Durasi Total | Skor (Grade) | TP / FP / FN (DAST) | Precision | Recall | F1-Score | Local SAST |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **BEFORE Pure DAST (Rentan + Live Gemini)** | **32 detik** ($\le 60$ dtk) | **0 / 100 (F)** | **10 / 0 / 0** | **100.0%** | **100.0%** | **100.0%** | — |
| **BEFORE Hybrid DAST + Local SAST (Docker v3.0.0)** | **18 detik** ($\le 60$ dtk) | **0 / 100 (F)** | **0 FP** | **100.0%** | — | — | **5 file (`538 ms`), 4 Peringatan + 1 Lulus** |
| **AFTER (`SECURE_MODE=true`)** | **21 detik** ($\le 60$ dtk) | **100 / 100 (A)** | **0 Peringatan** | — | — | — | — |

- **Rumus Skor (`scoreCalculator.js`):** `Skor = max(0, 100 − ΣW)` dengan deduplikasi per `(rule_code, target_origin)` — bobot: `CRITICAL = −25`, `HIGH = −15`, `MEDIUM = −7`, `INFO / LULUS = 0`.
- **Rentang Grade:** `A (90–100)`, `B (80–89)`, `C (70–79)`, `D (60–69)`, `E (40–59)`, `F (0–39)`.

---

## Arsitektur Monorepo

| Workspace | Stack | Peran |
| :--- | :--- | :--- |
| `vibesec-web/` | React 19, Vite 6, Tailwind CSS v4, Lucide, Recharts, Socket.io Client | Landing Page, Auth OTP 3 Langkah & Lupa Password, Dashboard, Quick Scan Setup, Live Scan Monitor, Audit Report & `AiPromptModal`, Riwayat Proyek, Before vs After, Referensi OWASP, Pengaturan, Panel Admin (`Precision/Recall/F1` + CSV) |
| `vibesec-server/` | Node.js, Express 5, Socket.io, Helmet, Prisma 6, MySQL 8.x, `@google/genai`, Nodemailer | REST API, JWT + `token_version` Session Revocation, Kuota Harian WIB (`00:00 WIB`), Isolated WebSocket Rooms, Scoring Engine, Single-Batch Gemini Remediation + `remediation_caches` + Fallback Kamus Lokal, Admin Accuracy & CSV Export |
| `vibesec-agent/` | Node.js CLI, Playwright, `@babel/parser`, `fast-glob`, `ignore`, Socket.io Client, Chalk, Ora | Local Hybrid Agent: Origin Guard ketat, Dual-Stack Port Probe, Visual Bounding Box + Jeda Login Manual, BFS + DOM Diffing + Auto-Hover + Action Blacklist, Backend Port Sniffer, 5 Modul OWASP DAST, & **Mesin Local SAST Zero-Upload (`--dir`)** |
| `vulnerable-test-app/` | React (`:3000`) + Express (`:5000`, bound `127.0.0.1`) | Aplikasi uji terkontrol **TugasKu** dengan sakelar `SECURE_MODE=true` / `VITE_SECURE_MODE=true` untuk evaluasi akurasi & demo sidang **Before vs After** |

---

## 5 Kategori OWASP Top 10 (Dual-Mode: Pure DAST + Local SAST)

1. **A01 — Broken Access Control:** Unauthenticated Forced Browsing via konteks Incognito (anti-SPA Soft-200) & replay API privat + Audit CORS (runtime & SAST AST `SAST_A01_CORS_WILDCARD`).
2. **A02 — Cryptographic Failures & Client Secret Exposure:** Deteksi prefix API Key + **Contextual Shannon Entropy ($H(X) > 4.5$)** pada bundel JS, `localStorage`/`sessionStorage`, maupun kode sumber lokal (`SAST_A02_HARDCODED_SECRET`) dengan **sensor karakter tengah wajib**, deteksi secret di query URL, serta audit HSTS (`INFO` pada `http://localhost`).
3. **A03 — Injection:** Safe Reflected/DOM XSS probing memakai canary HTML inert (`"><vibesec-xss-test data-id="1">`), Error-Based SQL/NoSQL check, serta analisis AST SAST untuk sink berbahaya (`dangerouslySetInnerHTML`, `innerHTML`, `v-html`, Raw SQL concatenation, `eval`/`exec`).
4. **A05 — Security Misconfiguration:** Audit 4 HTTP Security Headers, Active File Probing anti-SPA Soft-200 (`/.env`, `/.git/config`, dll.), Directory Listing, Verbose Stack Trace, serta deteksi SAST `APP_DEBUG=true` / `DEBUG=True`.
5. **A07 — Identification & Authentication Failures:** Audit flag Cookie sesi (`HttpOnly`, `SameSite`, `Secure` lokal=`INFO` baik di runtime maupun kode `Set-Cookie`/`res.cookie`), Auth Form Hygiene, & Controlled Login Rate-Limit Check.

---

## Panduan Instalasi & Menjalankan Lokal

### Prasyarat
- **Node.js `>= 18`** (direkomendasikan Node.js 22 LTS)
- **MySQL 8.x** (Laragon) aktif pada `localhost:3306` dengan database `vibesec_db`
- Browser **Google Chrome / Microsoft Edge** atau Chromium Playwright (`npx playwright install chromium`)

### 1. Instalasi Dependensi & Konfigurasi `.env`
```bash
npm install
```
1. Salin `vibesec-server/.env.example` menjadi `vibesec-server/.env`, lalu isi:
   - `DATABASE_URL` (contoh: `mysql://root:@localhost:3306/vibesec_db`)
   - `JWT_SECRET` (string acak minimal 32 karakter)
   - `GEMINI_API_KEY` (dari [Google AI Studio](https://aistudio.google.com/apikey) Free Tier) & `GEMINI_MODELS="gemini-3.5-flash-lite,gemini-3.5-flash"`
   - `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS` (Gmail App Password untuk OTP & Lupa Password)
2. Salin `vibesec-web/.env.example` menjadi `vibesec-web/.env`.

### 2. Migrasi Database & Seeder Awal
```bash
npm run db:generate
npm run db:migrate
npm run db:seed
```
Akun Admin default hasil seed: `admin@vibesec.id` / `AdminVibeSec2026!` (peran `ADMIN`, kuota Unlimited, akses **Panel Admin**).

### 3. Menjalankan Aplikasi Utama
```bash
# Terminal 1 — Backend API & WebSocket (http://localhost:4000)
npm run dev:server

# Terminal 2 — Web Dashboard (http://localhost:5173)
npm run dev:web
```

---

## Skenario Demo Sidang TA (Before vs After)

1. **Jalankan Target Uji Mode BEFORE (Rentan):**
   ```bash
   # Terminal 3 — Backend TugasKu (127.0.0.1:5000)
   npm run dev:test-be

   # Terminal 4 — Frontend TugasKu (localhost:3000)
   npm run dev:test-fe
   ```
2. Masuk ke Dashboard VibeSec (`http://localhost:5173`) menggunakan akun Admin (`admin@vibesec.id`) atau akun user terdaftar.
3. Buat **Audit Baru** dengan nama proyek `TugasKu` dan target `http://localhost:3000`. Pilih **Pure DAST (Black-Box)** atau aktifkan **Hybrid (DAST + Local SAST)** dengan path folder `./vulnerable-test-app`.
4. Jalankan perintah agent yang tampil di layar pada Terminal 5 (di folder root `vibesec`):
   ```bash
   # Pure DAST:
   npm run agent -- --token VS-XXXX-XXXX

   # Atau Hybrid (DAST + Local SAST Zero-Upload):
   npm run agent -- --token VS-XXXX-XXXX --dir "./vulnerable-test-app"
   ```
5. Saat jendela Chromium menampilkan banner hijau **Jeda Login Manual**, login di halaman TugasKu menggunakan akun demo `budi@kampus.ac.id` / `Mahasiswa2026`, lalu klik **Lanjutkan Pemeriksaan**.
6. Setelah selesai (~25–35 detik), tunjukkan **Laporan Audit (Skor 0/100 Grade F)**, **Penjelasan Gemini AI**, dan **Salin Prompt Perbaikan AI (1-Click)**.
7. **Uji Mode AFTER (Sesudah Diperbaiki):** hentikan Terminal 3 & 4, lalu jalankan ulang dalam mode aman (PowerShell):
   ```powershell
   # Terminal 3 (Backend Aman)
   $env:SECURE_MODE="true"; npm run dev:test-be

   # Terminal 4 (Frontend Aman)
   $env:VITE_SECURE_MODE="true"; npm run dev:test-fe
   ```
8. Klik **Re-Scan Proyek** pada proyek `TugasKu`, jalankan kembali `vibesec-agent` dengan token baru -> tunjukkan skor naik menjadi **100/100 (Grade A)**!
9. Buka halaman **Before vs After** untuk menampilkan perbandingan langsung + **Matriks Verifikasi OWASP** (klik **Ekspor Lampiran PDF**), serta buka **Panel Admin** (`/admin`) untuk menampilkan **Precision 100% / Recall 100% / F1-Score 100%** dan **Ekspor CSV Bab 4**.

---

## Panduan Deployment dengan Docker Compose (Lokal & VPS Kampus)

VibeSec sudah dilengkapi `docker-compose.yml` berisi 3 container terintegrasi dalam satu jaringan internal:
- **`vibesec-db`** (`mysql:8.4`, volume persisten `vibesec_mysql_data`, dipetakan ke `127.0.0.1:3307` agar tidak bentrok dengan MySQL Laragon `3306`)
- **`vibesec-server`** (`node:22-alpine`, otomatis menjalankan `prisma migrate deploy` + `seed.js` saat startup, aktif `REMOTE_AGENT_MODE=true`)
- **`vibesec-web`** (`nginx:1.27-alpine`, melayani React SPA + reverse proxy `/api/` dan `/socket.io/` WebSocket Upgrade dalam 1 port tunggal `WEB_PORT=8080`)

> **Catatan Arsitektur:** `vibesec-agent` tetap dijalankan di laptop pengguna (bukan di dalam Docker VPS) agar dapat mengakses `localhost` target, dan `vulnerable-test-app` tidak dijalankan di produksi VPS.

### 1. Uji Coba Docker di Laptop
```powershell
# Salin template .env.docker.example menjadi .env.docker lalu isi kunci rahasia
Copy-Item .env.docker.example .env.docker

# Build & nyalakan seluruh stack (DB + Backend + Frontend/Nginx)
docker compose --env-file .env.docker up -d --build

# Cek status health container
docker compose ps
```
Buka **`http://localhost:8080`** di browser! Saat membuat sesi scan, perintah agent otomatis diarahkan ke `--server http://localhost:8080`.

### 2. Deploy ke VPS Kampus (1 Subdomain: `https://vibesec.tifpsdku.com`)
1. Clone repo ke VPS, lalu buat `.env.docker` dari `.env.docker.example` dan ubah:
   - `CLIENT_ORIGIN=https://vibesec.tifpsdku.com`
   - `PUBLIC_SERVER_URL=https://vibesec.tifpsdku.com`
   - Password MySQL & `JWT_SECRET` acak baru yang kuat.
2. Jalankan:
   ```bash
   docker compose --env-file .env.docker up -d --build
   ```
3. Arahkan reverse proxy Nginx host kampus (`https://vibesec.tifpsdku.com`, HTTPS SSL) ke `http://127.0.0.1:8080` dengan header `Upgrade` & `Connection "upgrade"` untuk WebSocket.
4. Publikasikan `vibesec-agent` ke npmjs.com (hapus `"private": true` di `vibesec-agent/package.json`, lalu jalankan `npm publish --access public`) agar pengguna lain dapat langsung menjalankan:
   ```bash
   npx -y vibesec-agent@latest --token VS-XXXX-XXXX --server https://vibesec.tifpsdku.com
   ```

---

## Prinsip Etika & Keamanan
- VibeSec **secara mutlak hanya mengizinkan target `localhost`, `127.0.0.1`, atau `[::1]`** (Origin Guard aktif di Frontend, Backend, dan Local Agent + Playwright route lock).
- **Zero-Upload Local SAST Privacy:** Analisis kode sumber (AST + Regex + Entropy) berjalan 100% lokal di mesin pengguna (`node_modules`, `vendor`, `.git`, `dist`, `build`, dan file biner dilewati otomatis). Tidak pernah meng-upload seluruh file proyek ke server atau LLM — hanya potongan **±4 baris kode** yang sudah disensor.
- Seluruh API Key / Secret yang terdeteksi di sisi browser maupun kode sumber **selalu disensor** (`AIzaSyD...xYz9`) sebelum dikirim melalui WebSocket.
- **Action Blacklist** melindungi elemen destruktif (`logout`, `keluar`, `delete`, `hapus`, `remove`, `destroy`, `reset`) agar tidak pernah diklik saat pemindaian.
- Kunci `GEMINI_API_KEY`, `JWT_SECRET`, dan kredensial SMTP hanya disimpan di sisi Backend Server (`.env` dan `.env.docker` masuk `.gitignore`).
