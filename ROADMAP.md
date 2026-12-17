# Roadmap Pengembangan VibeSec (v3.0.0 — 34 Sesi Mikro)

Panduan pengerjaan bertahap (**1 halaman atau 1 modul fitur per sesi**) untuk menjaga kualitas implementasi Tugas Akhir, kemiripan desain Figma `VibeSec UI v2.0`, dan riwayat commit GitHub yang rapi.

> Acuan spesifikasi: [prd_vibesec.md](./prd_vibesec.md) (`v3.0.0` — Dual-Mode Pure DAST & Hybrid DAST + Local SAST)

## Ringkasan Progres Saat Ini

| Metrik | Status |
| :--- | :--- |
| **Total Progres** | **34 / 34 Sesi Selesai (100% ✅ SELESAI)** |
| **Terakhir Selesai** | **Fase H (Sesi 30–34, `v3.0.0`)** — Upgrade **Dual-Mode Hybrid (DAST + Local SAST Zero-Upload)** (AST DFS + Regex + Shannon Entropy + Code Slicing ±4 baris tersensor), Gemini Code-Aware + Timeout Guard, UI Hybrid + Pembersihan Istilah Internal, Stack Docker Compose v3.0.0, & Uji E2E Hybrid (`18 dtk`, 0 kebocoran secret, 0 FP di Panel Admin) |
| **Target Berikutnya** | **Proyek `v3.0.0` Selesai 100% — Siap Demo Sidang TA & Deployment VPS Kampus (`vibesec.tifpsdku.com`)!** |

| Fase | Progres | Status |
| :--- | :---: | :--- |
| **Fase A — Fondasi Monorepo, Database & Halaman Utama** | 1 / 1 | ✅ SELESAI |
| **Fase B — Autentikasi, OTP Email & Reset Password** | 7 / 7 | ✅ SELESAI |
| **Fase C — Dashboard, Manajemen Proyek & WebSocket Room** | 6 / 6 | ✅ SELESAI |
| **Fase D — Target Uji Terkontrol & Core Local DAST Agent** | 4 / 4 | ✅ SELESAI |
| **Fase E — 5 Modul Aturan OWASP Top 10 di `vibesec-agent`** | 5 / 5 | ✅ SELESAI |
| **Fase F — Scoring, Gemini AI Remediation, Laporan & Before-After** | 4 / 4 | ✅ SELESAI |
| **Fase G — Panel Admin, Uji Akurasi TA & Docker Compose** | 2 / 2 | ✅ SELESAI |
| **Fase H — Upgrade Dual-Mode Hybrid (DAST + Local SAST) `v3.0.0`** | 5 / 5 | ✅ SELESAI |

**Keterangan Label:** `✅ SELESAI` = sudah dikerjakan & di-push ke GitHub · `🔄 SEDANG DIKERJAKAN` = sedang berlangsung · `⏳ BELUM` = belum dikerjakan.

---

## Fase A — Fondasi Monorepo, Database & Halaman Utama
- [x] `✅ SELESAI` **Sesi 01:** Update PRD `v2.1.0`, setup monorepo NPM Workspaces, Design System Figma (`01`), **Public Landing Page (`02`)** di `/`, Prisma 6 schema, seeder & migrasi MySQL (`init_vibesec`).

## Fase B — Autentikasi, OTP Email & Reset Password
- [x] `✅ SELESAI` **Sesi 02:** Backend Auth Inti — `authMiddleware.js` (JWT + `token_version`), `otpRateLimiter.js`, `POST /api/auth/register/request-otp`, dan template HTML Email OTP (`Figma 11`).
- [x] `✅ SELESAI` **Sesi 03:** Backend Auth Lanjutan — `verify-otp`, `complete-register`, `login`, `GET /api/auth/me`, serta `quotaMiddleware.js` (reset `00:00 WIB` + batas 1 sesi scan aktif).
- [x] `✅ SELESAI` **Sesi 04:** Backend Reset Password — `forgot-password`, `verify-reset-otp`, `reset-password` (opsi cabut sesi perangkat lain + email notifikasi perubahan password `Figma 22b`).
- [x] `✅ SELESAI` **Sesi 05:** Frontend `AuthContext.jsx`, `AuthSplitLayout.jsx`, & halaman **Login (`Figma 07`)** terhubung penuh ke Backend.
- [x] `✅ SELESAI` **Sesi 06:** Frontend halaman **Register Step 1 (Data Akun)** & **Step 2 (Verifikasi OTP + Error States — `Figma 08, 09, 09b`)**.
- [x] `✅ SELESAI` **Sesi 07:** Frontend halaman **Register Step 3 (Buat Password — `Figma 10`)** + uji alur registrasi sampai login.
- [x] `✅ SELESAI` **Sesi 08:** Frontend halaman **Lupa Password 3 Langkah & Reset Berhasil (`Figma 20, 21, 22, 22b`)**.

## Fase C — Dashboard, Manajemen Proyek & WebSocket Room
- [x] `✅ SELESAI` **Sesi 09:** Backend `projectController.js` & `scanController.js` — CRUD proyek, strict localhost validator, pembuatan `ScanSession` (`session_token` TTL 10 menit).
- [x] `✅ SELESAI` **Sesi 10:** Backend WebSocket Room Terisolasi (`scanSocket.js`) — handshake Agent, kunci token sekali pakai, streaming log & state machine `ScanStatus`.
- [x] `✅ SELESAI` **Sesi 11:** Frontend `AppShell` + Sidebar + halaman **Dashboard & Empty State (`Figma 03, 12`)**.
- [x] `✅ SELESAI` **Sesi 12:** Frontend **Scan Setup Form & 4 Kondisi Validasi/Error** (non-localhost, port mati, kuota habis, koneksi putus — `Figma 13`).
- [x] `✅ SELESAI` **Sesi 13:** Frontend halaman **Menunggu Local Agent (`Figma 14`)** lengkap dengan tombol salin perintah CLI & hitung mundur TTL 10 menit.
- [x] `✅ SELESAI` **Sesi 14:** Frontend **Live Scan Monitor (`Figma 04`)** — progres 4 fase, penghitung Peringatan/Info/Lulus, dan terminal log WebSocket real-time.

## Fase D — Target Uji Terkontrol & Core Local DAST Agent
- [x] `✅ SELESAI` **Sesi 15:** `vulnerable-test-app` Backend (`:5000`, bound `127.0.0.1`) — tanam celah terukur A01, A03, A05, A07 + endpoint aman (*safe controls*).
- [x] `✅ SELESAI` **Sesi 16:** `vulnerable-test-app` Frontend (`:3000`) — halaman publik, login, dashboard privat, dropdown profil, form komentar/pencarian, dan kebocoran secret A02.
- [x] `✅ SELESAI` **Sesi 17:** `vibesec-agent` Core — handshake Socket.io, cek port aktif, `playwrightRunner.js` (+ Crash Detector), dan visual terminal CLI (`Figma 15`).
- [x] `✅ SELESAI` **Sesi 18:** `vibesec-agent` Visual & Crawler — `boundingBoxOverlay.js` (kotak lime bergerak + banner jeda login manual), `bfsPreAuthCrawler.js`, `domDiffPostAuthCrawler.js` (+ Auto-Hover & Action Blacklist), dan `backendPortSniffer.js`.

## Fase E — 5 Modul Aturan OWASP Top 10 di `vibesec-agent`
- [x] `✅ SELESAI` **Sesi 19:** Modul **OWASP A01 (`a01BrokenAccessControl.js`)** — Incognito Forced Browsing anti-SPA-false-positive & audit CORS.
- [x] `✅ SELESAI` **Sesi 20:** Modul **OWASP A02 (`a02CryptoAndClientSecret.js`)** — Regex + Contextual Shannon Entropy + sensor secret + HSTS (`INFO`) & secret di query URL.
- [x] `✅ SELESAI` **Sesi 21:** Modul **OWASP A03 (`a03InjectionScanner.js`)** — Safe XSS probing (form, query, `location.hash`) & Error-Based SQL/NoSQL Injection (HTML + Network JSON).
- [x] `✅ SELESAI` **Sesi 22:** Modul **OWASP A05 (`a05SecurityMisconfig.js`)** — HTTP Security Headers, Active File Probing anti-SPA Soft-200 (`/.env`, `/.git/config`, dll.), Directory Listing, & Stack Trace.
- [x] `✅ SELESAI` **Sesi 23:** Modul **OWASP A07 (`a07AuthAndCookieAudit.js`)** — Audit flag Cookie (`HttpOnly`, `SameSite`, `Secure` lokal=`INFO`), Auth Form Hygiene, & Controlled Login Rate-Limit Check.

## Fase F — Scoring, Gemini AI Remediation, Laporan & Before-After
- [x] `✅ SELESAI` **Sesi 24:** Backend `scoreCalculator.js` (deduplikasi penalti) + `geminiRemediation.js` (Single-Batch `@google/genai`, multi-model free-tier fallback chain, `remediation_caches`, & fallback kamus lokal).
- [x] `✅ SELESAI` **Sesi 25:** Frontend **Audit Report (`Figma 05`)**, **`AiPromptModal` + toast disalin (`Figma 18`)**, & **State Akhir Scan / Crash / Fallback + Tulis Ulang Gemini (`Figma 16`)**.
- [x] `✅ SELESAI` **Sesi 26:** Frontend halaman **Riwayat Proyek (`Figma 17`)** & **Before vs After Comparison Sidang TA (`Figma 06`)**.
- [x] `✅ SELESAI` **Sesi 27:** Frontend halaman **Referensi OWASP Top 10** & **Pengaturan Akun / Keamanan Sesi**.

## Fase G — Panel Admin, Uji Akurasi TA & Docker Compose
- [x] `✅ SELESAI` **Sesi 28:** Backend & Frontend **Panel Admin (`Figma 19`)** — monitoring pengguna/kuota/cache-hit Gemini, kalkulasi **Precision / Recall / F1-Score**, dan **Ekspor CSV** lampiran Bab 4 TA.
- [x] `✅ SELESAI` **Sesi 29:** Uji End-to-End (Black-Box, performa <= 60 detik, skenario demo *Before vs After*), kontainerisasi **Docker Compose** (MySQL 8.4 + Express/Socket.io + Nginx SPA/WS Proxy), & finalisasi `README.md`.

## Fase H — Upgrade Dual-Mode Hybrid (DAST + Local SAST Zero-Upload) `v3.0.0`
- [x] `✅ SELESAI` **Sesi 30 (H1):** Upgrade `prd_vibesec.md` ke `v3.0.0`, tambah enum & kolom Hybrid (`ScanMode`, `DetectionSource`, `SCANNING_SAST`, `local_folder_path`, `detected_stack`, `file_path`, `line_number`, `code_snippet`) + migrasi Prisma & 10 template fallback SAST di `owaspFallbackDictionary.js`.
- [x] `✅ SELESAI` **Sesi 31 (H2):** Bangun mesin **Local SAST** di `vibesec-agent/src/sast/` (`folderValidator.js` anti-`node_modules`/`.git`/`vendor`, `codeSlicer.js` ±4 baris tersensor, `routeExtractor.js`, `secretScanner.js` Shannon Entropy, `astScanner.js` `@babel/parser` DFS + Regex multi-stack) & flag CLI `--dir`.
- [x] `✅ SELESAI` **Sesi 32 (H3):** Upgrade `vibesec-server` (`scanSocket.js`, `scanController.js`, `projectController.js`, `quotaMiddleware.js`, `scoreCalculator.js`, `geminiRemediation.js` code-aware + timeout guard, `adminController.js` pemisahan evaluasi DAST vs SAST, serta `trust proxy` untuk Nginx).
- [x] `✅ SELESAI` **Sesi 33 (H4):** Upgrade `vibesec-web` — pemilih Dual-Mode (**Pure DAST** vs **Hybrid DAST + Local SAST**), input path folder lokal + hint Zero-Upload Privacy, tahap `SCANNING_SAST` di Live Scan Monitor, filter & badge `DAST`/`SAST` + `CodeSnippetBlock` di Audit Report & `AiPromptModal`, serta pembersihan istilah internal (`Fase 2`, `FR-*`) dari antarmuka publik.
- [x] `✅ SELESAI` **Sesi 34 (H5):** Rebuild stack Docker `v3.0.0`, uji End-to-End Hybrid nyata terhadap `vulnerable-test-app` via Nginx Docker (`18 dtk`, 5 file SAST dipindai dalam `538 ms`, 0 kebocoran secret mentah, 0 FP di Panel Admin), & pembaruan dokumentasi final.
