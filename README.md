# VibeSec (`vibesec.id`)

**Sistem Audit Keamanan Aplikasi Web Lokal Hasil AI-Assisted Coding Menggunakan Metode Dynamic Application Security Testing (DAST) Berbasis OWASP Top 10**

Proyek Tugas Akhir D3 Teknik Informatika — implementasi lengkap sesuai [prd_vibesec.md](./prd_vibesec.md) (`v2.1.0`) dan [ROADMAP.md](./ROADMAP.md) (**29 / 29 Sesi Selesai — 100%**).

---

## Ringkasan Hasil Uji Akurasi & Performa (Siap Bab 4 TA)

Pengujian otomatis End-to-End dilakukan pada `vulnerable-test-app` (`http://localhost:3000` + `http://127.0.0.1:5000`) terhadap **10 skenario Ground Truth** (`accuracy_ground_truths`):

| Skenario Uji | Durasi Total | Skor (Grade) | TP / FP / FN | Precision | Recall | F1-Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **BEFORE (Rentan + Live Gemini `gemini-3.5-flash-lite`)** | **32 detik** ($\le 60$ dtk) | **0 / 100 (F)** | **10 / 0 / 0** | **100.0%** | **100.0%** | **100.0%** |
| **AFTER (`SECURE_MODE=true`)** | **21 detik** ($\le 60$ dtk) | **100 / 100 (A)** | **0 Peringatan** | — | — | — |

- **Rumus Skor (`scoreCalculator.js`):** `Skor = max(0, 100 − ΣW)` dengan deduplikasi per `(rule_code, target_origin)` — bobot: `CRITICAL = −25`, `HIGH = −15`, `MEDIUM = −7`, `INFO / LULUS = 0`.
- **Rentang Grade:** `A (90–100)`, `B (80–89)`, `C (70–79)`, `D (60–69)`, `E (40–59)`, `F (0–39)`.

---

## Arsitektur Monorepo

| Workspace | Stack | Peran |
| :--- | :--- | :--- |
| `vibesec-web/` | React 19, Vite 6, Tailwind CSS v4, Lucide, Recharts, Socket.io Client | Landing Page, Auth OTP 3 Langkah & Lupa Password, Dashboard, Quick Scan Setup, Live Scan Monitor, Audit Report & `AiPromptModal`, Riwayat Proyek, Before vs After, Referensi OWASP, Pengaturan, Panel Admin (`Precision/Recall/F1` + CSV) |
| `vibesec-server/` | Node.js, Express 5, Socket.io, Helmet, Prisma 6, MySQL 8.x, `@google/genai`, Nodemailer | REST API, JWT + `token_version` Session Revocation, Kuota Harian WIB (`00:00 WIB`), Isolated WebSocket Rooms, Scoring Engine, Single-Batch Gemini Remediation + `remediation_caches` + Fallback Kamus Lokal, Admin Accuracy & CSV Export |
| `vibesec-agent/` | Node.js CLI, Playwright (Chrome/Edge auto-fallback), Socket.io Client, Chalk, Ora | Local DAST Agent: Origin Guard ketat, Dual-Stack Port Probe, Visual Bounding Box Acid Lime + Jeda Login Manual 3-jalur, BFS Pre-Auth (`d <= 2`), DOM Diffing Post-Auth + Auto-Hover + Action Blacklist, Backend Port Sniffer, & 5 Modul OWASP Top 10 |
| `vulnerable-test-app/` | React (`:3000`) + Express (`:5000`, bound `127.0.0.1`) | Aplikasi uji terkontrol **TugasKu** dengan sakelar `SECURE_MODE=true` / `VITE_SECURE_MODE=true` untuk evaluasi akurasi & demo sidang **Before vs After** |

---

## 5 Kategori OWASP Top 10 (Pure DAST Runtime)

1. **A01 — Broken Access Control:** Unauthenticated Forced Browsing via konteks Incognito (anti-SPA Soft-200) & replay API privat + Audit CORS (refleksi origin asing / wildcard + credentials).
2. **A02 — Cryptographic Failures & Client Secret Exposure:** Deteksi prefix API Key + **Contextual Shannon Entropy ($H(X) > 4.5$)** pada bundel JS & `localStorage`/`sessionStorage` (dengan **sensor karakter tengah wajib**), deteksi secret di query URL, serta audit HSTS (`INFO` pada `http://localhost`).
3. **A03 — Injection:** Safe Reflected/DOM XSS probing memakai canary HTML inert tanpa skrip eksekusi (`"><vibesec-xss-test data-id="1">`) pada form & `location.hash`, serta Error-Based SQL/NoSQL check (menyadap Network JSON & DOM HTML).
4. **A05 — Security Misconfiguration:** Audit 4 HTTP Security Headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`), Active File Probing anti-SPA Soft-200 (`/.env`, `/.env.local`, `/.git/config`, `/backup.sql`, `/phpinfo.php`, `/swagger.json`), Directory Listing, dan Verbose Stack Trace.
5. **A07 — Identification & Authentication Failures:** Audit flag Cookie sesi (`HttpOnly`, `SameSite` -> `PERINGATAN`; `Secure` lokal -> `INFO`), Auth Form Hygiene, dan Controlled Login Rate-Limit Check.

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
3. Buat **Audit DAST Baru** dengan nama proyek `TugasKu` dan target `http://localhost:3000`.
4. Jalankan perintah agent yang tampil di layar pada Terminal 5 (di folder root `vibesec`):
   ```bash
   npm run agent -- --token VS-XXXX-XXXX
   ```
5. Saat jendela Chromium menampilkan banner hijau **Jeda Login Manual**, login di halaman TugasKu menggunakan akun demo `budi@kampus.ac.id` / `Mahasiswa2026`, lalu klik **Lanjutkan Pemeriksaan Fase 2**.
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

## Panduan Singkat Deployment ke VPS (Produksi Publik)

1. **Build Frontend (`vibesec-web`):**
   - Atur `vibesec-web/.env` dengan URL API & Socket VPS (`VITE_API_URL="https://api.domainmu.id/api"` dan `VITE_SOCKET_URL="https://api.domainmu.id"`).
   - Jalankan `npm run build --workspace=vibesec-web` lalu layani folder `vibesec-web/dist/` menggunakan **Nginx** atau **Caddy** (aktifkan SPA fallback `try_files $uri /index.html;` dan HTTPS TLS).
2. **Jalankan Backend (`vibesec-server`) dengan PM2:**
   - Atur `vibesec-server/.env`: `NODE_ENV=production`, `CLIENT_ORIGIN="https://domainmu.id"`, `DATABASE_URL` MySQL VPS, `JWT_SECRET` acak baru, `GEMINI_API_KEY`, dan SMTP.
   - Jalankan `npm run db:deploy --workspace=vibesec-server` (`prisma migrate deploy`) dan `npm run db:seed`.
   - Jalankan server via PM2 (`pm2 start vibesec-server/src/server.js --name vibesec-server`) dan konfigurasi Reverse Proxy Nginx/Caddy dengan dukungan **WebSocket Upgrade** (`Upgrade` & `Connection: upgrade`) menuju port `4000`.
3. **Publikasi `vibesec-agent` ke npm (untuk mode `npx`):**
   - Dari folder `vibesec-agent/`, jalankan `npm publish --access public`.
   - Pengguna mana pun kini dapat langsung mengaudit aplikasi `localhost` di laptop mereka masing-masing cukup dengan:
     ```bash
     npx vibesec-agent --token VS-XXXX-XXXX --server https://api.domainmu.id
     ```
   - `vibesec-agent` tetap berjalan di laptop pengguna dan **hanya mengakses `localhost` pengguna**, bukan jaringan server VPS.

---

## Prinsip Etika & Keamanan
- VibeSec **secara mutlak hanya mengizinkan target `localhost`, `127.0.0.1`, atau `[::1]`** (Origin Guard aktif di Frontend, Backend, dan Local Agent + Playwright route lock).
- Seluruh API Key / Secret yang terdeteksi di sisi browser target **selalu disensor** (`AIzaSyD...xYz9`) sebelum dikirim melalui WebSocket.
- **Action Blacklist** melindungi elemen destruktif (`logout`, `keluar`, `delete`, `hapus`, `remove`, `destroy`, `reset`) agar tidak pernah diklik saat pemindaian.
- Kunci `GEMINI_API_KEY`, `JWT_SECRET`, dan kredensial SMTP hanya disimpan di sisi Backend Server (`.env` masuk `.gitignore`).
