# Roadmap Pengembangan Harian VibeSec (29 Sesi Mikro)

Panduan pengerjaan bertahap (**1 halaman atau 1 modul fitur per sesi**) untuk menjaga kualitas implementasi Tugas Akhir, kemiripan desain Figma `VibeSec UI v2.0`, dan riwayat commit GitHub yang rapi.

> Acuan spesifikasi: [prd_vibesec.md](./prd_vibesec.md) (`v2.1.0`)

---

## Fase A — Fondasi Monorepo, Database & Halaman Utama
- [x] **Sesi 01:** Update PRD `v2.1.0`, setup monorepo NPM Workspaces, Design System Figma (`01`), **Public Landing Page (`02`)** di `/`, Prisma 6 schema, seeder & migrasi MySQL (`init_vibesec`).

## Fase B — Autentikasi, OTP Email & Reset Password
- [ ] **Sesi 02:** Backend Auth Inti — `authMiddleware.js` (JWT + `token_version`), `otpRateLimiter.js`, `POST /api/auth/register/request-otp`, dan template HTML Email OTP (`Figma 11`).
- [ ] **Sesi 03:** Backend Auth Lanjutan — `verify-otp`, `complete-register`, `login`, `GET /api/auth/me`, serta `quotaMiddleware.js` (reset `00:00 WIB` + batas 1 sesi scan aktif).
- [ ] **Sesi 04:** Backend Reset Password — `forgot-password`, `verify-reset-otp`, `reset-password` (opsi cabut sesi perangkat lain + email notifikasi perubahan password `Figma 22b`).
- [ ] **Sesi 05:** Frontend `AuthContext.jsx`, `AuthSplitLayout.jsx`, & halaman **Login (`Figma 07`)** terhubung penuh ke Backend.
- [ ] **Sesi 06:** Frontend halaman **Register Step 1 (Data Akun)** & **Step 2 (Verifikasi OTP + Error States — `Figma 08, 09, 09b`)**.
- [ ] **Sesi 07:** Frontend halaman **Register Step 3 (Buat Password — `Figma 10`)** + uji alur registrasi sampai login.
- [ ] **Sesi 08:** Frontend halaman **Lupa Password 3 Langkah & Reset Berhasil (`Figma 20, 21, 22, 22b`)**.

## Fase C — Dashboard, Manajemen Proyek & WebSocket Room
- [ ] **Sesi 09:** Backend `projectController.js` & `scanController.js` — CRUD proyek, strict localhost validator, pembuatan `ScanSession` (`session_token` TTL 10 menit).
- [ ] **Sesi 10:** Backend WebSocket Room Terisolasi (`scanSocket.js`) — handshake Agent, kunci token sekali pakai, streaming log & state machine `ScanStatus`.
- [ ] **Sesi 11:** Frontend `AppShell` + Sidebar + halaman **Dashboard & Empty State (`Figma 03, 12`)**.
- [ ] **Sesi 12:** Frontend **Scan Setup Form & 4 Kondisi Validasi/Error** (non-localhost, port mati, kuota habis, koneksi putus — `Figma 13`).
- [ ] **Sesi 13:** Frontend halaman **Menunggu Local Agent (`Figma 14`)** lengkap dengan tombol salin perintah CLI & hitung mundur TTL 10 menit.
- [ ] **Sesi 14:** Frontend **Live Scan Monitor (`Figma 04`)** — progres 4 fase, penghitung Peringatan/Info/Lulus, dan terminal log WebSocket real-time.

## Fase D — Target Uji Terkontrol & Core Local DAST Agent
- [ ] **Sesi 15:** `vulnerable-test-app` Backend (`:5000`, bound `127.0.0.1`) — tanam celah terukur A01, A03, A05, A07 + endpoint aman (*safe controls*).
- [ ] **Sesi 16:** `vulnerable-test-app` Frontend (`:3000`) — halaman publik, login, dashboard privat, dropdown profil, form komentar/pencarian, dan kebocoran secret A02.
- [ ] **Sesi 17:** `vibesec-agent` Core — handshake Socket.io, cek port aktif, `playwrightRunner.js` (+ Crash Detector), dan visual terminal CLI (`Figma 15`).
- [ ] **Sesi 18:** `vibesec-agent` Visual & Crawler — `boundingBoxOverlay.js` (kotak lime bergerak + banner jeda login manual), `bfsPreAuthCrawler.js`, `domDiffPostAuthCrawler.js` (+ Auto-Hover & Action Blacklist), dan `backendPortSniffer.js`.

## Fase E — 5 Modul Aturan OWASP Top 10 di `vibesec-agent`
- [ ] **Sesi 19:** Modul **OWASP A01 (`a01BrokenAccessControl.js`)** — Incognito Forced Browsing anti-SPA-false-positive & audit CORS.
- [ ] **Sesi 20:** Modul **OWASP A02 (`a02CryptoAndClientSecret.js`)** — Regex + Contextual Shannon Entropy + sensor secret + HSTS (`INFO`) & secret di query URL.
- [ ] **Sesi 21:** Modul **OWASP A03 (`a03InjectionScanner.js`)** — Safe XSS probing (form, query, `location.hash`) & Error-Based SQL/NoSQL Injection (HTML + Network JSON).
- [ ] **Sesi 22:** Modul **OWASP A05 (`a05SecurityMisconfig.js`)** — HTTP Security Headers, Active File Probing anti-SPA Soft-200 (`/.env`, `/.git/config`, dll.), Directory Listing, & Stack Trace.
- [ ] **Sesi 23:** Modul **OWASP A07 (`a07AuthAndCookieAudit.js`)** — Audit flag Cookie (`HttpOnly`, `SameSite`, `Secure` lokal=`INFO`), Auth Form Hygiene, & Controlled Login Rate-Limit Check.

## Fase F — Scoring, Gemini AI Remediation, Laporan & Before-After
- [ ] **Sesi 24:** Backend `scoreCalculator.js` (deduplikasi penalti) + `geminiRemediation.js` (Single-Batch `@google/genai`, multi-model free-tier fallback chain, `remediation_caches`, & fallback kamus lokal).
- [ ] **Sesi 25:** Frontend **Audit Report (`Figma 05`)**, **`AiPromptModal` + toast disalin (`Figma 18`)**, & **State Akhir Scan / Crash / Fallback + Tulis Ulang Gemini (`Figma 16`)**.
- [ ] **Sesi 26:** Frontend halaman **Riwayat Proyek (`Figma 17`)** & **Before vs After Comparison Sidang TA (`Figma 06`)**.
- [ ] **Sesi 27:** Frontend halaman **Referensi OWASP Top 10** & **Pengaturan Akun / Keamanan Sesi**.

## Fase G — Panel Admin, Uji Akurasi TA & Siap Sidang
- [ ] **Sesi 28:** Backend & Frontend **Panel Admin (`Figma 19`)** — monitoring pengguna/kuota/cache-hit Gemini, kalkulasi **Precision / Recall / F1-Score**, dan **Ekspor CSV** lampiran Bab 4 TA.
- [ ] **Sesi 29:** Uji End-to-End (Black-Box, performa <= 60 detik, skenario demo *Before vs After*) & finalisasi `README.md` siap sidang TA.
