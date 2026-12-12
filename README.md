# VibeSec (`vibesec.id`)

**Sistem Audit Keamanan Aplikasi Web Lokal Hasil AI-Assisted Coding Menggunakan Metode Dynamic Application Security Testing (DAST) Berbasis OWASP Top 10**

Proyek Tugas Akhir D3 Teknik Informatika — mengacu pada [prd_vibesec.md](./prd_vibesec.md) (`v2.1.0`).

---

## Arsitektur Monorepo

| Workspace | Stack | Peran |
| :--- | :--- | :--- |
| `vibesec-web/` | React (Vite), Tailwind CSS, Lucide, Recharts, Socket.io Client | Dashboard Web, Auth OTP 3 Langkah, Live Scan Monitor, Laporan Audit, Before vs After, Panel Admin |
| `vibesec-server/` | Node.js, Express, Socket.io, Prisma 6, MySQL 8.x, `@google/genai` | REST API, WebSocket Room Terisolasi, Kuota Harian WIB, Scoring Engine, Multi-Model Gemini Remediation + Cache |
| `vibesec-agent/` | Node.js CLI, Playwright, Socket.io Client, Chalk, Ora | Local DAST Scanner (Visual Bounding Box, BFS Pre-Auth, DOM Diff Post-Auth, Backend Port Sniffer, 5 Rule OWASP Top 10) |
| `vulnerable-test-app/` | React + Express (`:3000` & `:5000`) | Aplikasi uji rentan terkontrol untuk evaluasi akurasi (Precision, Recall, F1-Score) dan demo sidang TA |

## 5 Kategori OWASP Top 10 (Runtime DAST)
- **A01 — Broken Access Control:** Unauthenticated Forced Browsing (Incognito) & CORS Misconfiguration
- **A02 — Cryptographic Failures & Client Secret Exposure:** Regex + Contextual Shannon Entropy pada JS Bundle/Storage, HSTS, dan Secret di URL
- **A03 — Injection:** Safe Reflected/DOM XSS Probing & Error-Based SQL/NoSQL Injection (HTML + Network JSON)
- **A05 — Security Misconfiguration:** HTTP Security Headers, Active File Probing anti-SPA Soft-200 (`/.env`, `/.git/config`, dll.), Directory Listing, Stack Trace
- **A07 — Identification & Authentication Failures:** Audit Cookie (`HttpOnly`, `SameSite`, `Secure`), Auth Form, dan Controlled Rate-Limit Check

## Panduan Menjalankan Lokal

### Prasyarat
- Node.js `>= 18` (disarankan Node.js 22 LTS)
- MySQL 8.x (Laragon) dengan database `vibesec_db`

### Instalasi
```bash
npm install
```

### Konfigurasi Environment
1. Salin `vibesec-server/.env.example` menjadi `vibesec-server/.env`, lalu isi `DATABASE_URL`, `JWT_SECRET`, `GEMINI_API_KEY`, dan konfigurasi SMTP.
2. Salin `vibesec-web/.env.example` menjadi `vibesec-web/.env`.

### Migrasi Database & Seeder
```bash
npm run db:generate
npm run db:migrate
npm run db:seed
```

### Menjalankan Layanan
```bash
# Terminal 1: Backend Server (http://localhost:4000)
npm run dev:server

# Terminal 2: Frontend Web Dashboard (http://localhost:5173)
npm run dev:web

# Terminal 3: Local DAST Agent
npm run agent -- --token VS-XXXX-XXX
```

## Prinsip Etika & Keamanan
- VibeSec **secara mutlak hanya mengizinkan target `localhost` / `127.0.0.1` / `[::1]`**.
- Seluruh API Key / Secret yang ditemukan di sisi browser target disensor sebelum dikirim ke server.
- Kunci `GEMINI_API_KEY` dan kredensial SMTP hanya disimpan di `.env` Backend Server.
