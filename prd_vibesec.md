# Product Requirements Document (PRD): VibeSec

**Rancang Bangun VibeSec: Sistem Audit Keamanan Aplikasi Web Lokal Hasil AI-Assisted Coding Menggunakan Metode Hybrid DAST (Black-Box) & Local SAST (White-Box) Berbasis OWASP Top 10**

| Metadata Dokumen | Detail Informasi |
| :--- | :--- |
| **Nama Produk** | **VibeSec** (`vibesec.id`) |
| **Versi Dokumen** | `v3.0.0` (*Living Document — Dual-Mode Pure DAST & Hybrid Local SAST, Docker Ready*) |
| **Status** | *Implemented & Verified* |
| **Metode Pengujian** | **Dual-Mode: Pure DAST (*Black-Box*) & Hybrid DAST + Local SAST (*White-Box AST, Regex, Shannon Entropy*)** |
| **Standar Acuan Rule** | **OWASP Top 10** (5 Kategori: A01, A02, A03, A05, A07 — Runtime & Source Code Pinpointing) |
| **Arsitektur Sistem** | Cloud/Docker Web Dashboard + Local CLI Agent (*Playwright Runtime + Local AST/Entropy Scanner*) |
| **Tech Stack Utama** | Full-Stack JavaScript (React 19, Vite 6, Tailwind CSS v4, Node.js, Express 5, MySQL 8.4 / Prisma 6, Playwright, `@babel/parser`, `fast-glob`, Docker Compose) |
| **Model AI / LLM** | Google Gemini Free-Tier Chain via `@google/genai` (`gemini-3.5-flash-lite`, `gemini-3.5-flash` + *Fallback* Kamus Lokal) |

---

## Riwayat Perubahan Dokumen (*Living Document Changelog*)

> **INSTRUKSI LIVING DOCUMENT:** Dokumen ini bersifat hidup (*living document*). Setiap penambahan fitur, perubahan skema tabel, atau penyesuaian alur kerja selama pengembangan Tugas Akhir **WAJIB** dicatat pada tabel di bawah ini sebelum mengubah kode program, agar pengembang dan *AI Coding Agent* selalu memiliki konteks yang sinkron.

| Versi | Tanggal | Bagian yang Diubah | Deskripsi Perubahan |
| :--- | :--- | :--- | :--- |
| `v0.1` | 16 Okt 2026 | Konsep Awal | Perumusan sistem audit keamanan khusus `localhost` dengan visualisasi kotak bergerak (*bounding box*). |
| `v0.8` | 16 Okt 2026 | Isolasi & Multi-Port | Penambahan isolasi sesi *multi-user* pada port yang sama (`localhost:3000`) dan deteksi otomatis port *Frontend* ke *Backend API*. |
| `v1.0` | 16 Okt 2026 | Baseline Hybrid | Penambahan autentikasi wajib Login + OTP Email, kuota harian ($5\times$/hari untuk User, Unlimited untuk Admin), dan konsep awal Hybrid DAST-SAST. |
| `v2.0` | 06 Nov 2026 | **Revisi Dosen Pembimbing (Fokus Murni DAST / Black-Box & OWASP Top 10)** | **Perubahan Mayor:** Menghapus modul SAST (pembacaan folder kode sumber lokal) sesuai arahan dosen pembimbing agar penelitian fokus mendalam pada **DAST (*Black-Box Testing*)**. Menetapkan **OWASP Top 10** (A01, A02, A03, A05, A07) sebagai standar aturan pengujian, menyederhanakan input pengguna (hanya URL `localhost`), serta memindahkan deteksi kebocoran *API Key* ke analisis *Client-Side Bundle & Network Traffic* di browser. |
| `v2.1` | 12 Des 2026 | **Sinkronisasi Figma UI v2.0, Hardening Keamanan & Evaluasi Akurasi TA** | Menambahkan alur Lupa/Reset Password 3 langkah + pencabutan sesi (`token_version`), hashing OTP + `purpose`/`is_used`, validasi ketat URL berbasis `new URL()`, kuota WIB (`Asia/Jakarta`) & batas 1 sesi aktif, TTL token sesi 10 menit, aturan anti-*false positive* DAST (SPA Soft-200, Contextual Shannon Entropy, HSTS/Cookie `Secure` berstatus `INFO` di HTTP lokal, deduplikasi penalti skor), migrasi ke `@google/genai` dengan multi-model free-tier fallback di `.env`, serta Modul Panel Admin & Uji Akurasi (*Precision, Recall, F1-Score, Ekspor CSV*). |
| `v3.0` | 17 Des 2026 | **Upgrade Dual-Mode Hybrid DAST + Local SAST (White-Box) & Docker Compose** | Menambahkan dukungan **Dual-Mode** opsional: **Pure DAST (URL saja)** dan **Hybrid DAST + Local SAST (URL + Path Folder Proyek Lokal)** di dalam `vibesec-agent` (Zero-Upload Privacy, Smart Exclusion `node_modules`/`vendor`/`.git`, AST `@babel/parser` + Regex PHP/Laravel/.env + Shannon Entropy, Code Slicer $\pm 5$ baris tersensor, Route Extractor, dan AI Fix Prompt spesifik file + nomor baris). Turut mempaketkan `vibesec-db`, `vibesec-server`, dan `vibesec-web` (Nginx) dalam `docker-compose.yml`. |

---

## 1. Problem Statement (Pernyataan Masalah)

1. **Kerentanan Keamanan Akibat Fenomena *Vibe Coding*:**
   Penggunaan *AI Coding Agent* (seperti Cursor, GitHub Copilot, Google Antigravity, Windsurf, dan ChatGPT) memudahkan mahasiswa serta pengembang pemula membangun aplikasi web secara instan hanya melalui instruksi teks (*prompt*). Namun, kode yang dihasilkan sering kali hanya berfokus pada fungsionalitas ("yang penting jalan") tanpa memperhatikan celah keamanan saat aplikasi berjalan (*runtime*), seperti:
   * Halaman internal (*Dashboard*, *Profile*, *Admin*) yang lupa diproteksi autentikasi sehingga dapat ditembus langsung tanpa login (**OWASP A01: Broken Access Control**) serta konfigurasi *CORS* yang terbuka bebas.
   * Kebocoran *API Key / Secret Token* yang ikut ter-bundle ke dalam kode JavaScript *Frontend* di browser, tersimpan telanjang di `localStorage`, atau tidak adanya *header* enkripsi HSTS (**OWASP A02: Cryptographic Failures**).
   * Form input tanpa validasi dan sanitasi yang rentan terhadap serangan *Cross-Site Scripting (XSS)* dan *SQL Injection* (**OWASP A03: Injection**).
   * Absennya *HTTP Security Headers*, *directory listing* yang terbuka, serta tereksposnya file sensitif seperti `/.env` dan `/.git/config` melalui URL lokal (**OWASP A05: Security Misconfiguration**).
   * Pengelolaan sesi login dan *Cookie* yang tidak aman karena tidak memiliki atribut `HttpOnly`, `SameSite`, atau `Secure` (**OWASP A07: Identification and Authentication Failures**).

2. **Keterbatasan Alat Pemindai Keamanan Saat Ini:**
   * Alat uji keamanan web yang ada (seperti DiagnoSEO atau Mozilla Observatory) umumnya mengharuskan aplikasi di-*hosting* ke domain publik terlebih dahulu, atau mengunci fitur pemeriksaan aktif (*active probing* seperti deteksi file `.env`/`.git` terbuka dan *directory listing*) di balik verifikasi kepemilikan `robots.txt` serta langganan berbayar (Pro).
   * Alat DAST tradisional (seperti OWASP ZAP) memiliki antarmuka teknis yang sangat rumit bagi mahasiswa pemula, tidak menampilkan visualisasi elemen mana yang sedang diuji secara *real-time*, dan tidak menyediakan *prompt* perbaikan yang siap diberikan kembali ke *AI Agent*.

3. **Risiko Penyalahgunaan Alat Audit Keamanan:**
   Apabila sebuah sistem pemindai celah keamanan mengizinkan input domain publik (`.com`, `.id`, `.ac.id`), sistem tersebut berisiko tinggi disalahgunakan oleh pihak tidak bertanggung jawab untuk memindai dan menyerang situs milik pihak ketiga tanpa izin.

---

## 2. Goals (Tujuan Sistem)

1. **Ethical Local-Only Black-Box Auditing (100% Gratis & Aman):** Membangun sistem audit keamanan berbasis **DAST (*Black-Box Testing*)** yang secara mutlak hanya mengizinkan pengujian pada lingkungan lokal (`localhost` / `127.0.0.1`), sehingga seluruh fitur *active probing* dapat dibuka gratis tanpa risiko penyalahgunaan ke situs publik.
2. **Pengujian Dua Fase Berstandar OWASP Top 10:** Menguji aplikasi saat sedang berjalan (*runtime*) baik sebelum login (*Pre-Auth*) maupun sesudah login (*Post-Auth* lintas port *Frontend* dan *Backend API*) menggunakan visualisasi **kotak-kotak bergerak (*visual bounding box*)** berdasarkan 5 kategori utama **OWASP Top 10** (A01, A02, A03, A05, A07).
3. **Dashboard Skor Terpadu & Bahasa Sederhana:** Menyajikan satu skor keamanan terpadu ($0\%$ hingga $100\%$ beserta *Grade* **A** sampai **F**) yang menyatukan penilaian *header*, *cookie*, eksposur file, autentikasi, dan injeksi form ke dalam status **PERINGATAN**, **INFO**, dan **LULUS**, lengkap dengan penjelasan berbahasa awam.
4. **Closed-Loop AI Remediation & Before-After Tracking:** Memanfaatkan **Google Gemini 2.5 Flash API** untuk menerjemahkan temuan teknis (URL, *Selector* Elemen HTML, *HTTP Header*, atau *Payload* Bukti) menjadi langkah perbaikan, menyusun **Prompt Perbaikan AI Agent** siap salin, memberikan alasan edukatif mengapa suatu komponen dinyatakan aman (*Lulus*), serta menyediakan grafik perbandingan skor sebelum dan sesudah perbaikan (*Before vs After*).

---

## 3. Target Users (Target Pengguna)

1. **Mahasiswa IT / Informatika:** Mahasiswa yang membangun proyek tugas kuliah, kerja praktik, atau Tugas Akhir dengan bantuan AI dan membutuhkan pengujian keamanan mandiri secara *Black-Box* sebelum penilaian atau *deployment*.
2. **Vibe Coders & Junior Developers:** Pengembang pemula yang mengandalkan *AI Agent* untuk membangun aplikasi web (*Frontend* & *Backend*) namun belum memahami pengujian keamanan berdasarkan standar OWASP Top 10.
3. **Administrator / Peneliti (`role: ADMIN`):** Pengelola sistem VibeSec yang memiliki kuota pemindaian tanpa batas (*Unlimited*) untuk pengujian akurasi sistem dan demonstrasi sidang Tugas Akhir.

---

## 4. User Stories

| ID | Sebagai... | Saya ingin... | Agar... |
| :--- | :--- | :--- | :--- |
| **US-01** | Pengguna Baru | Mendaftar akun menggunakan email aktif dan memverifikasi 6 digit kode OTP sebelum membuat *password* | Akun saya sah dan sistem terlindung dari serangan bot pembuatan akun palsu (*auto-register*). |
| **US-02** | Pengguna Terdaftar | Memasukkan nama proyek dan URL `localhost` beserta port-nya (tanpa perlu repot memilih folder kode) | Sistem dapat langsung menguji aplikasi lokal saya dari sisi luar (*Black-Box*) dengan cepat dan praktis. |
| **US-03** | Pengguna Terdaftar | Melihat proses pemindaian melalui jendela browser otomatis dengan animasi kotak-kotak bergerak yang menyorot elemen yang sedang diuji | Saya mengetahui secara visual bagian mana dari antarmuka aplikasi saya yang sedang diperiksa keamanannya. |
| **US-04** | Pengguna Terdaftar | Diberikan jeda interaktif untuk login secara manual setelah halaman publik selesai diperiksa, lalu menekan tombol lanjut | Robot pemeriksa dapat masuk ke halaman *Dashboard*, membuka *dropdown Profile*, dan menguji fitur internal setelah login. |
| **US-05** | Pengguna Terdaftar | Sistem mendeteksi port *Backend API* saya secara otomatis dari lalu lintas jaringan meskipun saya hanya memasukkan port *Frontend* | Keamanan *endpoint* API, header, dan konfigurasi CORS di sisi *Backend* saya ikut terperiksa secara utuh. |
| **US-06** | Pengguna Terdaftar | Melihat skor keamanan ($0-100\%$ & *Grade* A–F), kategori OWASP Top 10, tabel status (*Peringatan, Info, Lulus*), bukti elemen/URL yang rentan, penjelasan bahasa awam, serta tombol *Salin Prompt Perbaikan* | Saya memahami celah keamanan aplikasi saya (atau alasan mengapa sistem saya aman) dan bisa langsung menginstruksikan AI Agent untuk memperbaikinya. |
| **US-07** | Pengguna Terdaftar | Melakukan pemindaian ulang (*Re-Scan*) setelah memperbaiki aplikasi dan melihat grafik perbandingan skor *Before vs After* | Saya dapat mengukur dan membuktikan peningkatan keamanan aplikasi saya secara objektif. |

---

## 5. Functional Requirements (Kebutuhan Fungsional)

### 5.1 Modul Autentikasi, OTP Email, Reset Password & Kuota Harian (`FR-AUTH`)
* **FR-AUTH-01 (Registrasi 3 Langkah Wajib OTP):** Pengguna mendaftar melalui 3 langkah sesuai desain Figma: (1) mengisi Nama Lengkap, Email aktif, dan menyetujui pernyataan etika lokal; (2) memverifikasi 6 digit kode OTP (berlaku $5$ menit, disimpan dalam bentuk *hash* SHA-256 di database dengan `purpose = REGISTER` dan flag `is_used`); (3) membuat *password* kuat ($\ge 8$ karakter, huruf besar/kecil, angka) sebelum akun resmi disimpan ke tabel `users`.
* **FR-AUTH-02 (Anti-Spam OTP Rate Limiter):** Pengiriman OTP dibatasi maksimal $3$ kali per $15$ menit untuk setiap email/IP dengan jeda tunggu (*cooldown*) $60$ detik antar-permintaan. Maksimal kesalahan input OTP adalah $5$ kali sebelum kode otomatis hangus.
* **FR-AUTH-03 (Manajemen Kuota Scan Harian WIB & Batas Sesi Aktif):**
  * Pengguna dengan `role = USER` memiliki kuota maksimal **$5$ kali pemindaian per hari** (direset otomatis saat pergantian tanggal pada pukul `00:00 WIB` menggunakan zona waktu eksplisit `Asia/Jakarta`).
  * Kuota hanya dipotong saat laporan pemindaian selesai dibuat (`COMPLETED`); sesi yang dibatalkan atau gagal (`FAILED`) tidak mengurangi kuota. Untuk mencegah bypass kuota secara paralel, tiap pengguna dibatasi maksimal **$1$ sesi pemindaian aktif** pada satu waktu.
  * Pengguna dengan `role = ADMIN` memiliki kuota **Unlimited** (bebas batas harian).
* **FR-AUTH-04 (Lupa & Reset Password 3 Langkah + Cabut Sesi Perangkat Lain):**
  * Pengguna dapat mereset password melalui 3 langkah: (1) memasukkan email (pesan respons selalu netral guna mencegah *account enumeration*); (2) verifikasi 6 digit kode OTP (`purpose = RESET_PASSWORD`, berlaku $5$ menit, sekali pakai); (3) membuat password baru yang berbeda dari password lama.
  * Tersedia opsi **"Keluarkan semua perangkat lain"** yang menaikkan nilai `users.token_version` sehingga seluruh token JWT lama langsung tidak berlaku, serta mengirim email pemberitahuan keamanan setelah password berhasil diganti.

### 5.2 Modul Validasi Target & Isolasi Sesi Multi-User (`FR-CONN`)
* **FR-CONN-01 (Strict Localhost Validation Anti-Bypass):** Sistem wajib menolak semua URL selain `http://localhost:<port>`, `http://127.0.0.1:<port>`, atau `http://[::1]:<port>` (serta `https://` lokal jika menggunakan TLS lokal) dengan rentang port $1$–$65535$. Validasi dilakukan berlapis di *Frontend*, *Backend*, dan *Local Agent* menggunakan parser `new URL()` (menolak `username`/`password` di URL maupun domain jebakan seperti `localhost.evil.com`).
* **FR-CONN-02 (Target Reachability Check):** Sebelum memulai pemindaian, *Local Agent* memeriksa apakah port `localhost` yang dimasukkan benar-benar sedang menyala (*active listening*). Jika server lokal pengguna belum dinyalakan, sistem memunculkan pesan peringatan yang ramah beserta panduan perintah *start* dan tombol *Cek Lagi*.
* **FR-CONN-03 (Isolasi WebSocket Room & TTL Token Sesi):** Setiap sesi pengujian memiliki `session_token` unik yang mengikat `user_id` dan `project_id`, berlaku maksimal **$10$ menit** (`token_expires_at`), bersifat **sekali pakai** (*single-use* — langsung dikunci saat 1 Agent terhubung), dan dilindungi *rate limiter* saat handshake WebSocket. Meskipun puluhan pengguna memindai `http://localhost:3000` pada detik yang sama, aliran data WebSocket terisolasi di dalam *room* masing-masing.

### 5.3 Modul Pemindaian Dinamis / Two-Phase DAST (`FR-DAST`)
* **FR-DAST-01 (Visual Bounding Box Scanner):** *Playwright* membuka browser Chromium lokal dan menyuntikkan *overlay* (`#vibesec-overlay`) yang menggambar kotak sorotan bergerak di atas setiap elemen DOM (`<form>`, `<input>`, `<textarea>`, `<button>`, `<a>`) yang sedang diuji, dilengkapi indikator teks tahapan pengujian di bagian atas layar.
* **FR-DAST-02 (Fase 1 — Pre-Auth Scanning dengan BFS):** Sebelum login, robot menjelajahi halaman awal, *Register*, dan *Login* menggunakan algoritma *Breadth-First Search (BFS)* untuk menguji permukaan aplikasi yang terbuka bagi publik.
* **FR-DAST-03 (Jeda Interaktif Login Manual):** Setelah pemeriksaan halaman publik selesai, robot menghentikan *bounding box* dan memunculkan panel instruksi di atas browser: *"Pemeriksaan halaman publik selesai. Silakan Login ke aplikasi Anda, lalu klik tombol [Lanjutkan Pemeriksaan]."* (Dilengkapi pula dengan tombol *[Lewati — Aplikasi Tanpa Login]* jika aplikasi pengguna memang tidak memiliki fitur login).
* **FR-DAST-04 (Fase 2 — Post-Auth Scanning, DOM Diffing & Auto-Hover):**
  1. **DOM Tree Diffing:** Membandingkan struktur elemen HTML sebelum dan sesudah login. Jika halaman setelah login kembali ke URL yang sama (misal tetap di `/dashboard`), robot mendeteksi elemen baru yang muncul (seperti menu *Username* di *navbar* atau tombol aksi internal).
  2. **Auto-Hover Dropdown:** Melakukan simulasi arah kursor (`page.hover()`) pada menu profil/pengaturan di *navbar* untuk membuka menu *dropdown* tersembunyi (seperti link menuju `/profile`) dan memindai halaman tersebut.
  3. **Route Pattern Deduplication:** Hanya memindai $1$ sampel halaman untuk pola URL dinamis yang serupa (misal: memindai `/barang/1` dan melewati `/barang/2` s.d. `/barang/100`).
  4. **Action Blacklist Protection:** Robot dilarang keras mengklik tombol atau link yang mengandung kata `logout`, `keluar`, `sign out`, `hapus`, `delete`, `destroy`, atau `reset` agar sesi login tidak terputus dan data pengguna tidak terhapus.
* **FR-DAST-05 (Auto-Detect Backend Port & Multi-Port Audit):** Menyadap seluruh *request* jaringan (`fetch` / `axios` / `XHR`) menggunakan *Playwright Network Interceptor*. Jika *Frontend* (misal di port `3000`) memanggil API di port lokal lain (misal `localhost:5000` atau `localhost:8000`), sistem otomatis menguji port *Backend* tersebut secara *Black-Box*.
* **FR-DAST-06 (Origin Redirect Lock & Crash Detector):**
  1. Jika aplikasi `localhost` mencoba melakukan *redirect* ke domain internet luar, navigasi langsung diblokir otomatis.
  2. Jika server `localhost` pengguna tiba-tiba mati (*crash* / `ERR_CONNECTION_REFUSED` / `500 Internal Server Error` beruntun) saat menerima *input* pengujian, robot menghentikan pengujian dengan aman dan mencatatnya sebagai temuan kurangnya *Error Handling*.

### 5.4 Modul Aturan Pengujian Keamanan Berbasis OWASP Top 10 (`FR-OWASP`)
Seluruh pengujian DAST pada `vibesec-agent` dikelompokkan secara ketat ke dalam **5 Kategori OWASP Top 10** berikut:

1. **FR-OWASP-A01 (`A01:2021 - Broken Access Control`):**
   * **Unauthenticated Forced Browsing (Bypass Login Anti-SPA False Positive):** Membuka konteks browser *incognito* (tanpa *Cookie* / `Authorization` header) di akhir Fase 2, menembak ulang URL halaman privat (misal `/profile`, `/dashboard/admin`) hingga selesai render (*networkidle*), memverifikasi bahwa URL akhir tidak di-redirect ke `/login` dan konten privat benar-benar ter-render (bukan halaman kosong / fallback SPA), serta menembak langsung *endpoint* Backend API privat tanpa kredensial. Jika data privat dapat diakses dengan `200 OK`, ditandai sebagai `PERINGATAN` (*Critical*).
   * **CORS Misconfiguration:** Menguji apakah respons HTTP dari *Frontend* maupun *Backend API* mengembalikan `Access-Control-Allow-Origin: *` atau memantulkan *origin* sembarang bersamaan dengan `Access-Control-Allow-Credentials: true`.

2. **FR-OWASP-A02 (`A02:2021 - Cryptographic Failures & Client Secret Exposure`):**
   * **Client-Side Bundle & Storage Secret Leak (Contextual Entropy):** Memindai isi file JavaScript yang dimuat browser (*network script responses*), *inline* `<script>`, `localStorage`, dan `sessionStorage` menggunakan **Regex Prefix** (`AIza...`, `sk-...`, `ghp_...`, `eyJ...`) serta algoritma **Shannon Entropy kontekstual** (di sekitar kata kunci sensitif seperti `apiKey`, `secret`, `token`, `bearer`, `auth`, dan nilai storage) agar menghindari *false positive* dari *chunk hash* atau *minified code*.
   * **HSTS & Sensitive Data in URL:** Memeriksa keberadaan header `Strict-Transport-Security (HSTS)` (berstatus `INFO` pada target `http://localhost` sebagai edukasi pra-produksi HTTPS agar tidak memberi penalti tidak adil) serta mendeteksi pengiriman `password`, `token`, atau `api_key` melalui parameter *Query String* URL (`GET`, berstatus `PERINGATAN`).

3. **FR-OWASP-A03 (`A03:2021 - Injection`):**
   * **Reflected & DOM-Based XSS Probing:** Kotak bergerak menyuntikkan *payload* penguji aman (contoh: `"><vibesec-xss-test data-id="1">`) pada setiap `<input>`, `<textarea>`, parameter URL (*query string*), dan `location.hash`, lalu memeriksa apakah elemen `<vibesec-xss-test>` benar-benar ter-render tanpa di-*escape* di dalam pohon DOM.
   * **Error-Based SQL / NoSQL Injection Probing:** Menyuntikkan karakter penguji sintaks kueri (contoh: `' OR 1=1 --`, `"$gt": ""`) pada form login dan pencarian, lalu memeriksa baik HTML halaman maupun **response body JSON dari Network Interceptor** untuk mendeteksi kebocoran pesan *database syntax error* (seperti `SQLSTATE`, `You have an error in your SQL syntax`, `PrismaClientKnownRequestError`, `MongoError`).

4. **FR-OWASP-A05 (`A05:2021 - Security Misconfiguration`):**
   * **HTTP Security Headers Audit:** Memeriksa kelengkapan dan ketepatan konfigurasi `Content-Security-Policy (CSP)`, `X-Frame-Options` (Anti-Clickjacking), `X-Content-Type-Options: nosniff`, dan `Referrer-Policy`.
   * **Sensitive File & Directory Exposure Probing (Anti-SPA Soft-200):** Melakukan *active HTTP probing* ke path sensitif pada port *Frontend* dan *Backend*: `/.env`, `/.env.local`, `/.git/config`, `/phpinfo.php`, `/backup.sql`, `/swagger.json`, serta memeriksa adanya *Directory Listing* (`Index of /`) dan *Verbose Stack Trace* pada halaman *error*. Untuk mencegah *false positive* fallback `index.html` pada SPA, file sensitif hanya ditandai rentan jika `Content-Type` bukan `text/html` (kecuali Directory Listing) dan pola kontennya cocok dengan format file asli (misal `KEY=VALUE`, `[core]`, `CREATE TABLE`, atau `"openapi"`).

5. **FR-OWASP-A07 (`A07:2021 - Identification and Authentication Failures`):**
   * **Session Cookie Security Audit:** Memeriksa seluruh *Cookie* sesi autentikasi yang dibuat setelah pengguna login—apakah atribut `HttpOnly` (mencegah pencurian cookie via XSS) dan `SameSite` (mencegah CSRF) telah diaktifkan (`PERINGATAN` jika absen), serta atribut `Secure` (berstatus `INFO` pada `http://localhost` sebagai persiapan HTTPS produksi).
   * **Weak Auth Form & Controlled Brute-Force Protection Check:** Memeriksa apakah input password menggunakan `type="password"`, memiliki atribut `autocomplete` yang tepat, serta melakukan uji terkendali non-destruktif ($6$–$8$ percobaan login dummy gagal) pada *endpoint* login untuk memeriksa keberadaan pembatas percobaan (*Rate Limiting* `429 Too Many Requests` / header `X-RateLimit-*`).

### 5.5 Modul Penilaian, Rekomendasi LLM & Dashboard Laporan (`FR-REP`)
* **FR-REP-01 (Skor Keamanan, Deduplikasi Penalti & Grade):** Menghitung skor $0-100\%$ beserta *Grade* (**A, B, C, D, E, F**) dengan **deduplikasi penalti per kombinasi `(rule_code, target_origin)`** agar temuan berulang di banyak halaman (misal header CSP hilang di 10 halaman) tidak langsung menggerus skor menjadi 0, serta mengelompokkan setiap item pemeriksaan ke dalam status **PERINGATAN**, **INFO**, atau **LULUS**.
* **FR-REP-02 (Single-Batch Multi-Model Gemini Remediation, Caching & Retry):** Mengirimkan daftar temuan DAST yang belum ada di `remediation_caches` ke **Google Gemini API (`@google/genai`)** dalam $1$ kali panggilan API terstruktur (*JSON Schema*) menggunakan rantai model *free-tier* yang dapat dikonfigurasi di `.env` (`GEMINI_MODELS`, misal `gemini-2.5-flash-lite,gemini-2.5-flash`). Jika semua model terkena *rate limit* (`429`) atau tidak tersedia, sistem otomatis memakai kamus *Fallback Template* lokal (`llm_source = FALLBACK`) dan menyediakan tombol **"Tulis ulang dengan Gemini"** pada halaman laporan.
* **FR-REP-03 (Komparasi Before vs After & Hasil Sementara):** Menampilkan grafik peningkatan skor, perbandingan jumlah *Peringatan / Info / Lulus*, durasi pemindaian, dan riwayat sesi per proyek. Apabila server target *crash* di tengah pemindaian (`FAILED`), sistem tetap menyimpan hasil temuan sementara agar pengguna tetap mendapat umpan balik tanpa mengurangi kuota harian.

### 5.6 Modul Panel Admin & Evaluasi Akurasi Sidang TA (`FR-ADMIN`)
* **FR-ADMIN-01 (Monitoring Operasional & Pengguna):** Halaman khusus `role = ADMIN` untuk memantau jumlah pengguna terverifikasi, total scan harian, rasio *cache hit* Gemini, jumlah kejadian *fallback template*, serta daftar pengguna beserta pemakaian kuota hariannya.
* **FR-ADMIN-02 (Benchmark Akurasi Deteksi & Ekspor CSV):** Menyediakan halaman perbandingan hasil pemindaian terhadap daftar celah terukur (*ground truth*) pada `vulnerable-test-app` guna menghitung **True Positive (TP), False Positive (FP), False Negative (FN), Precision, Recall, dan F1-Score** secara otomatis, dilengkapi tombol **Ekspor CSV** untuk lampiran pengujian Bab 4 Tugas Akhir.

---

## 6. Non-Functional Requirements (Kebutuhan Non-Fungsional)

1. **Performance (Kinerja):**
   * Waktu eksekusi pemindaian DAST (di luar jeda waktu saat pengguna mengetik login manual) hingga laporan selesai dibuat oleh LLM adalah $\le 60$ detik.
2. **Privacy & Data Security (Privasi & Keamanan):**
   * Apabila ditemukan *API Key* atau *Token* yang bocor di bundel *Frontend* / `localStorage`, `vibesec-agent` wajib menyensor bagian tengah string tersebut (contoh: `AIzaSyD...9xYz`) sebelum dikirimkan ke server `vibesec-server`.
   * Kunci `GEMINI_API_KEY` dan `SMTP_PASS` disimpan secara eksklusif di `.env` server *Backend*.
3. **Reliability & Fallback (Keandalan):**
   * Apabila layanan Gemini API mengalami gangguan atau batas *rate limit*, sistem wajib menggunakan kamus *Fallback Template* lokal di database sehingga laporan skor dan tabel rekomendasi tetap berhasil dibuat $100\%$.
4. **Localization (Bahasa Antarmuka):**
   * Seluruh antarmuka web, *overlay* kotak bergerak, status (*Peringatan, Info, Lulus*), label kategori OWASP Top 10, penjelasan celah, dan rekomendasi wajib menggunakan **Bahasa Indonesia** yang jelas dan edukatif.

---

## 7. Scope Project (Ruang Lingkup Proyek)

### 7.1 In Scope (Dikerjakan Sekarang)
* Pengembangan Web Dashboard (`vibesec-web`) dan Backend Server (`vibesec-server`) lengkap dengan Register OTP Email, Login JWT, Kuota Harian ($5\times$/hari User & Unlimited Admin), Laporan Audit ala DiagnoSEO dengan pengelompokan **OWASP Top 10**, dan Grafik *Before vs After*.
* Pengembangan *Local DAST Scanner Agent* (`vibesec-agent`) berbasis Node.js CLI + Playwright dengan visualisasi *bounding box* bergerak.
* Pengujian **Pure DAST (*Black-Box*)** 2 Fase (*Pre-Auth* & *Post-Auth*), *DOM Tree Diffing*, *Auto-Hover Dropdown*, deteksi otomatis port *Backend API*, dan pengujian berdasarkan 5 kategori **OWASP Top 10** (A01, A02, A03, A05, A07).
* Integrasi **Gemini 2.5 Flash API** dengan *Single-Batch Prompting* dan *Smart Caching*.
* Pembuatan $1$ aplikasi web sampel yang memiliki celah keamanan (*Vulnerable Test App*) untuk kebutuhan pengujian akurasi dan demo sidang Tugas Akhir.

### 7.2 Out of Scope (Ditunda / Dikeluarkan untuk Mencegah *Scope Creep*)
* **Pengujian SAST (*White-Box Source Code Folder Scanning*):** Sesuai revisi dosen pembimbing untuk memilih salah satu metode, analisis statis pembacaan direktori file kode sumber lokal dikeluarkan dari ruang lingkup agar pengujian **DAST (*Black-Box*)** lebih fokus dan mendalam.
* **Pemindaian Domain Publik:** Dilarang memindai domain `.com`, `.id`, atau IP publik secara permanen.
* **Kategori OWASP Non-Runtime:** Kategori OWASP yang tidak dapat diuji secara otomatis melalui DAST *Black-Box* (seperti *A04: Insecure Design* atau *A06: Vulnerable and Outdated Components* yang membutuhkan audit *file dependency* SAST) tidak dimasukkan.
* **Serangan Destruktif:** Tidak melakukan serangan *DDoS* atau *Brute-Force* ribuan kali yang dapat melumpuhkan laptop pengguna.

---

## 8. Tech Stack

| Komponen | Teknologi / Library | Kegunaan Spesifik |
| :--- | :--- | :--- |
| **Frontend (`vibesec-web`)** | React.js (Vite), Tailwind CSS, `react-router-dom`, `lucide-react`, `recharts`, `axios`, `socket.io-client` | Antarmuka pengguna sesuai Figma Design System (`#191A23`, `#B9FF66`, `#F6F6F8`, `#FE6B6B`, Inter & JetBrains Mono), kartu skor (*donut gauge*), tabel temuan OWASP Top 10, grafik *Before vs After*, dan Panel Admin. |
| **Backend (`vibesec-server`)** | Node.js, Express.js, `socket.io`, Prisma ORM 6 (`prisma@^6`), MySQL 8.x (Laragon) | REST API, manajemen sesi WebSocket *multi-user* ber-TTL, kalkulasi skor terdeduplikasi, dan penyimpanan riwayat audit. |
| **Auth & Email OTP** | `jsonwebtoken`, `bcryptjs`, `nodemailer`, `express-rate-limit`, `crypto` (SHA-256 OTP hash) | Keamanan login JWT + `token_version`, *hashing password & OTP*, pengiriman OTP & notifikasi reset via Gmail SMTP, dan proteksi anti-bot. |
| **AI / LLM Engine** | `@google/genai` (Multi-Model Free-Tier Chain via `GEMINI_MODELS`, default `gemini-2.5-flash-lite,gemini-2.5-flash`) | Menerjemahkan bukti temuan DAST menjadi penjelasan bahasa sederhana dan menyusun *Prompt Perbaikan AI Agent* dengan *Structured JSON Output* + *Fallback Template* lokal. |
| **Local DAST Agent (`vibesec-agent`)** | Node.js CLI, `playwright`, `socket.io-client`, `chalk`, `ora` | Otomasi browser Chromium lokal, injeksi visual *bounding box*, *DOM Diffing*, penyadapan port *Backend*, dan eksekusi 5 rule OWASP Top 10. |

---

## 9. Struktur Folder (Monorepo Architecture — Pure DAST)

Struktur proyek kini jauh lebih ramping dan terfokus karena seluruh modul di dalam `vibesec-agent` murni menangani pengujian dinamis (*DAST*):

```text
vibesec/
├── prd_vibesec.md                      # Living Document (Pedoman Utama Proyek & AI Agent)
├── README.md                           # Panduan instalasi, pengembangan & demo sidang TA
├── package.json                        # Konfigurasi NPM Workspaces
│
├── vibesec-web/                        # [1] FRONTEND WEB DASHBOARD (React.js + Vite + Tailwind)
│   ├── public/                         # Logo brand (logo-emblem.jpeg, logo-wordmark.png)
│   ├── src/
│   │   ├── components/
│   │   │   ├── layout/                 # Sidebar, AppShell, AuthSplitLayout
│   │   │   ├── ui/                     # Neo-Brutalist UI primitives (Button, Badge, OwaspTag, Card, Modal)
│   │   │   ├── dashboard/
│   │   │   │   ├── SecurityScoreCard.jsx   # Donut gauge 0-100%, Grade A-F, Badge Peringatan/Info/Lulus
│   │   │   │   ├── FindingsTable.jsx       # Tabel Status, Kategori OWASP, Periksa, Detail Bukti, Rekomendasi
│   │   │   │   ├── AiPromptModal.jsx       # Modal bukti HTTP/Selector DOM & tombol Salin Prompt AI + toast
│   │   │   │   └── BeforeAfterChart.jsx    # Grafik perbandingan skor antar-sesi scan
│   │   │   └── scanner/
│   │   │       ├── ScanSetupForm.jsx       # Input Nama Proyek & URL localhost:port + state validasi/kuota
│   │   │       └── LiveScanMonitor.jsx     # Tampilan progres real-time & log WebSocket Local Agent
│   │   ├── pages/
│   │   │   ├── LandingPage.jsx             # Public Landing Page (Figma 02)
│   │   │   ├── LoginPage.jsx               # Login (Figma 07)
│   │   │   ├── RegisterOtpPage.jsx         # Registrasi 3 langkah: Data, OTP, Buat Password (Figma 08-10)
│   │   │   ├── ForgotPasswordPage.jsx      # Reset Password 3 langkah + Cabut Sesi (Figma 20-22b)
│   │   │   ├── DashboardPage.jsx           # Dashboard, Empty State & Quick Scan Setup (Figma 03, 12, 13)
│   │   │   ├── LiveScanPage.jsx            # Menunggu Agent & Live Scan Monitor (Figma 14, 04, 16)
│   │   │   ├── ScanReportPage.jsx          # Laporan Audit DAST & Modal Prompt AI (Figma 05, 18)
│   │   │   ├── ProjectHistoryPage.jsx      # Riwayat Audit per proyek (Figma 17)
│   │   │   ├── BeforeAfterPage.jsx         # Komparasi Before vs After Sidang TA (Figma 06)
│   │   │   ├── OwaspReferencePage.jsx      # Referensi 5 kategori OWASP Top 10 runtime
│   │   │   ├── SettingsPage.jsx            # Pengaturan akun & keamanan sesi
│   │   │   └── AdminPanelPage.jsx          # Panel Admin & Uji Akurasi Precision/Recall/F1 + CSV (Figma 19)
│   │   ├── services/
│   │   │   ├── apiClient.js                # Konfigurasi Axios + JWT Header
│   │   │   └── socketClient.js             # Koneksi Socket.io ke vibesec-server
│   │   ├── context/
│   │   │   └── AuthContext.jsx             # State autentikasi & kuota user
│   │   ├── App.jsx
│   │   └── main.jsx
│   ├── .env.example
│   └── vite.config.js
│
├── vibesec-server/                     # [2] BACKEND API & WEBSOCKET SERVER (Node.js + Express)
│   ├── prisma/
│   │   ├── schema.prisma                   # Definisi tabel database MySQL
│   │   └── seed.js                         # Seeder akun Admin (Unlimited) & Fallback Templates OWASP
│   ├── src/
│   │   ├── config/
│   │   │   ├── prisma.js                   # Instance Prisma Client
│   │   │   ├── gemini.js                   # Konfigurasi Google Gemini 2.5 Flash
│   │   │   └── mailer.js                   # Konfigurasi Nodemailer SMTP Gmail
│   │   ├── middlewares/
│   │   │   ├── authMiddleware.js           # Verifikasi JWT Token
│   │   │   ├── quotaMiddleware.js          # Cek kuota 5x/hari, auto-reset harian, & bypass Admin
│   │   │   └── otpRateLimiter.js           # Anti-spam request OTP
│   │   ├── controllers/
│   │   │   ├── authController.js           # Register, Send OTP, Verify OTP, Login
│   │   │   ├── projectController.js        # Manajemen proyek & data Before-After
│   │   │   └── scanController.js           # Pembuatan sesi scan & penerimaan laporan Agent
│   │   ├── services/
│   │   │   ├── scoreCalculator.js          # Algoritma Weighted Scoring (0-100% & Grade A-F)
│   │   │   └── geminiRemediation.js        # Single-batch LLM prompting + Smart DB Caching
│   │   ├── sockets/
│   │   │   └── scanSocket.js               # Manajemen Room WebSocket berbasis session_token
│   │   ├── utils/
│   │   │   ├── localhostValidator.js       # Validasi ketat URL localhost / 127.0.0.1
│   │   │   └── owaspFallbackDictionary.js  # Template penjelasan bahasa sederhana tanpa LLM
│   │   └── server.js                       # Entry point Express & Socket.io
│   ├── .env.example
│   └── package.json
│
├── vibesec-agent/                      # [3] LOCAL DAST SCANNER AGENT DI LAPTOP USER (Node.js + Playwright)
│   ├── bin/
│   │   └── vibesec-agent.js                # CLI Entry point
│   ├── src/
│   │   ├── guards/
│   │   │   └── originGuard.js              # Blokir non-localhost & blokir eksternal redirect
│   │   ├── crawler/
│   │   │   ├── playwrightRunner.js         # Pengelola browser Chromium & deteksi server crash
│   │   │   ├── boundingBoxOverlay.js       # Injeksi CSS/JS kotak bergerak & banner jeda Login
│   │   │   ├── bfsPreAuthCrawler.js        # BFS Crawler halaman publik, Register, & Login
│   │   │   ├── domDiffPostAuthCrawler.js   # DOM Tree Diffing, Auto-Hover Dropdown, Action Blacklist
│   │   │   └── backendPortSniffer.js       # Penyadap request jaringan ke port Backend API lokal
│   │   └── owaspRules/                     # 5 Modul Pengujian DAST Berbasis OWASP Top 10
│   │       ├── a01BrokenAccessControl.js   # Uji Bypass Login (Incognito) & Audit CORS
│   │       ├── a02CryptoAndClientSecret.js # Cek HSTS & Deteksi API Key di JS Bundle/Storage (Entropy)
│   │       ├── a03InjectionScanner.js      # Safe Probing XSS & Error-based SQLi dengan Kotak Bergerak
│   │       ├── a05SecurityMisconfig.js     # Audit Security Headers & Probing /.env, /.git, Directory Listing
│   │       └── a07AuthAndCookieAudit.js    # Audit flag Cookie (HttpOnly, SameSite) & Proteksi Form Login
│   └── package.json
│
└── vulnerable-test-app/                # [4] APLIKASI DUMMY RENTAN UNTUK PENGUJIAN & DEMO SIDANG TA
    ├── frontend/                           # Berjalan di localhost:3000
    └── backend/                            # Berjalan di localhost:5000
```

---

## 10. Flow Data Antar Service (End-to-End Data Flow)

1. **Autentikasi & Konfigurasi Target (`vibesec-web` $\longrightarrow$ `vibesec-server`):**
   * Pengguna login di `vibesec-web` lalu memasukkan **Nama Proyek** dan **URL Target** (contoh: `http://localhost:3000`).
   * `vibesec-server` memvalidasi bahwa URL murni `localhost`/`127.0.0.1`, memeriksa kuota harian pengguna (`daily_scan_count < 5` atau `role === 'ADMIN'`), dan menerbitkan `session_token` unik (misal: `VS-7741-K9P`).
2. **Aktivasi & Handshake Local Agent (`vibesec-agent` $\longleftrightarrow$ `vibesec-server`):**
   * Pengguna menjalankan *Local Agent* di laptopnya yang terhubung ke *WebSocket Room* `VS-7741-K9P`.
   * Agent mengecek apakah `http://localhost:3000` sedang aktif menyala, lalu mengirim sinyal `AGENT_READY`.
3. **Eksekusi Fase 1 — Pre-Auth DAST & Multi-Port Sniffing (`vibesec-agent`):**
   * Agent membuka jendela Chromium menuju `http://localhost:3000` dan menampilkan animasi **kotak-kotak bergerak** di atas elemen halaman.
   * Agent menjelajahi halaman publik, *Register*, dan *Login* menggunakan algoritma **BFS**, sambil menjalankan aturan **OWASP A02** (cek HSTS & pindai bundel JS di browser), **OWASP A03** (uji injeksi XSS/SQLi pada form publik), dan **OWASP A05** (cek *Security Headers* serta probing `/.env` dan `/.git/config`).
   * Secara paralel, `backendPortSniffer.js` menyadap lalu lintas jaringan *Frontend* untuk mendeteksi port *Backend API* (misal `http://localhost:5000`).
4. **Jeda Interaktif Login & Fase 2 — Post-Auth DAST (`vibesec-agent`):**
   * Agent menampilkan *banner* di bagian atas jendela browser yang meminta pengguna login ke aplikasinya, lalu menekan tombol **[Lanjutkan Pemeriksaan]**.
   * Setelah login, Agent memeriksa keamanan *Cookie* sesi (**OWASP A07**), menjalankan algoritma **DOM Tree Diffing** untuk memeriksa elemen baru di *Dashboard*, melakukan **Auto-Hover** pada *navbar* untuk membuka *dropdown Profile*, menguji form internal (**OWASP A03**), dan mematuhi **Action Blacklist** (*Logout/Delete*).
   * Di akhir Fase 2, Agent membuka sesi *incognito* tanpa login di latar belakang dan mencoba menembak ulang semua URL halaman privat serta API privat yang ditemukan untuk menguji celah **Bypass Login (**OWASP A01**)**.
5. **Kalkulasi Skor, Remediasi Gemini LLM & Penyajian Laporan (`vibesec-server` $\longrightarrow$ `vibesec-web`):**
   * Agent menutup browser dan mengirimkan payload JSON hasil pemeriksaan DAST ke `vibesec-server`.
   * Server menghitung **Skor Keamanan ($0-100\%$)** dan **Grade (A–F)**, memeriksa tabel `remediation_caches`, dan mengirimkan temuan baru dalam **1 kali panggilan (*Single-Batch*)** ke **Gemini 2.5 Flash API**.
   * Server menyimpan hasil lengkap ke tabel `scan_findings`, menambah hitungan `daily_scan_count` pengguna, dan menampilkan dashboard laporan beserta grafik *Before vs After* di `vibesec-web`.

---

## 11. Keputusan Teknis (Architecture Decision Records & Algoritma)

### 11.1 Daftar Keputusan Arsitektur (ADR)
* **ADR-01 (Fokus Murni DAST / Black-Box Berbasis OWASP Top 10):** Sesuai arahan dosen pembimbing, pemindaian difokuskan sepenuhnya pada perilaku aplikasi saat berjalan (*runtime*) di browser tanpa membaca folder kode sumber. Hal ini membuat sistem kompatibel dengan **seluruh bahasa pemrograman web** (PHP, Laravel, Node.js, React, Python, Go) karena bekerja pada level protokol HTTP dan struktur DOM HTML.
* **ADR-02 (Hybrid Cloud Web + Local Playwright Agent):** Mengatasi isolasi jaringan `127.0.0.1` dan blokir *CORS/Same-Origin Policy* pada browser dengan mengeksekusi pemindaian langsung dari perangkat pengguna melalui *Local Agent*, sementara penyimpanan riwayat dan pemrosesan LLM berada di server pusat.
* **ADR-03 (Interactive Login + DOM Tree Diffing):** Menangani keragaman sistem autentikasi aplikasi modern dan kasus halaman *Single Page Application (SPA)* yang tidak mengubah URL setelah login, melainkan hanya mengubah struktur elemen DOM di dalam halaman *Dashboard*.
* **ADR-04 (Backend-Only Single-Batch LLM + Smart Caching):** Menempatkan pemanggilan Gemini API di *Backend Server* dengan teknik penggabungan satu paket (*single-batch*) dan penyimpanan *cache* di database guna melindungi kerahasiaan *API Key* milik pengembang serta menghemat konsumsi kuota LLM hingga $90\%$.

### 11.2 Spesifikasi Algoritma Inti pada DAST

1. **Algoritma *Breadth-First Search* (BFS) untuk *Pre-Auth Web Crawling*:**
   Menjelajahi tautan halaman publik secara melebar per level kedalaman ($d \le 2$) sebelum meminta pengguna login, agar robot memeriksa seluruh halaman permukaan (`/`, `/login`, `/register`) terlebih dahulu tanpa terjebak masuk terlalu dalam ke satu sub-fitur.
2. **Algoritma *DOM Tree Diffing* untuk *Post-Auth Element Discovery*:**
   Membandingkan himpunan *signature* simpul elemen interaktif pada pohon DOM sebelum login ($T_{\text{pre}}$) dan sesudah login ($T_{\text{post}}$) pada URL yang sama:
   $$\Delta T = T_{\text{post}} \setminus T_{\text{pre}}$$
   Kotak pemeriksa hanya perlu memfokuskan pengujian Fase 2 pada himpunan elemen baru $\Delta T$ (seperti menu *dropdown* profil dan form internal *Dashboard*).
3. **Algoritma *Shannon Entropy* (Deteksi Kebocoran *Secret* di Bundel JS Client — OWASP A02):**
   Untuk mendeteksi *API Key* yang tidak sengaja ikut ter-bundle ke kode JavaScript *Frontend* atau tersimpan di `localStorage` secara *Black-Box*, setiap string kandidat dengan panjang $L \ge 20$ karakter tanpa spasi diuji keacakannya menggunakan rumus:
   $$H(X) = -\sum_{i=1}^{n} P(x_i) \log_2 P(x_i)$$
   Di mana $P(x_i)$ adalah probabilitas kemunculan karakter ke-$i$ di dalam string tersebut. Apabila $H(X) > 4.5$, string tersebut ditandai sebagai kebocoran *Client-Side Secret / Token*.
4. **Algoritma *Weighted Security Scoring* (Skor $0-100\%$ & Grade A–F):**
   Skor awal proyek ditetapkan sebesar $100$. Setiap temuan berstatus `PERINGATAN` memberikan penalti berdasarkan tingkat keparahannya ($W_{\text{critical}} = 25$, $W_{\text{high}} = 15$, $W_{\text{medium}} = 7$), sedangkan status `INFO` ($W_{\text{low}} = 0$) dan `LULUS` ($0$) tidak mengurangi skor:
   $$\text{Security Score} = \max\left(0, 100 - \sum_{k=1}^{m} W_k\right)$$
   **Pemetaan Nilai Huruf (Grade):**
   * **A:** $90 - 100$ | **B:** $80 - 89$ | **C:** $70 - 79$ | **D:** $60 - 69$ | **E:** $40 - 59$ | **F:** $0 - 39$.

---

## 12. Struktur Database

* **Nama Database:** `vibesec_db`
* **DBMS:** MySQL 8.x (Dikelola menggunakan **Prisma ORM**)

### 12.1 Skema Prisma Lengkap (`vibesec-server/prisma/schema.prisma`)

```prisma
datasource db {
  provider = "mysql"
  url      = env("DATABASE_URL")
}

generator client {
  provider = "prisma-client-js"
}

enum Role {
  USER
  ADMIN
}

enum OtpPurpose {
  REGISTER
  RESET_PASSWORD
}

enum ScanStatus {
  WAITING_AGENT
  SCANNING_PRE_AUTH
  WAITING_USER_LOGIN
  SCANNING_POST_AUTH
  GENERATING_REPORT
  COMPLETED
  FAILED
  CANCELLED
}

enum OwaspCategory {
  A01_BROKEN_ACCESS_CONTROL
  A02_CRYPTOGRAPHIC_FAILURES
  A03_INJECTION
  A05_SECURITY_MISCONFIGURATION
  A07_AUTH_FAILURES
}

enum StatusBadge {
  PERINGATAN
  INFO
  LULUS
}

enum Severity {
  CRITICAL
  HIGH
  MEDIUM
  LOW
  NONE
}

enum LlmSource {
  GEMINI
  CACHE
  FALLBACK
}

model User {
  id               String    @id @default(uuid()) @db.Char(36)
  full_name        String    @db.VarChar(100)
  email            String    @unique @db.VarChar(150)
  password_hash    String    @db.VarChar(255)
  role             Role      @default(USER)
  is_verified      Boolean   @default(false)
  token_version    Int       @default(0)
  daily_scan_count Int       @default(0)
  last_scan_date   DateTime? @db.Date
  created_at       DateTime  @default(now())
  updated_at       DateTime  @default(now()) @updatedAt
  projects         Project[]

  @@map("users")
}

model OtpVerification {
  id                Int        @id @default(autoincrement())
  email             String     @db.VarChar(150)
  purpose           OtpPurpose @default(REGISTER)
  otp_hash          String     @db.Char(64)
  pending_full_name String?    @db.VarChar(100)
  verified_token    String?    @unique @db.Char(64)
  is_used           Boolean    @default(false)
  attempt_count     Int        @default(0)
  expires_at        DateTime
  created_at        DateTime   @default(now())

  @@index([email, purpose])
  @@map("otp_verifications")
}

model Project {
  id              String        @id @default(uuid()) @db.Char(36)
  user_id         String        @db.Char(36)
  project_name    String        @db.VarChar(120)
  target_url      String        @db.VarChar(255)
  primary_port    Int
  backend_port    Int?
  created_at      DateTime      @default(now())
  updated_at      DateTime      @default(now()) @updatedAt
  user            User          @relation(fields: [user_id], references: [id], onDelete: Cascade)
  scan_sessions   ScanSession[]

  @@index([user_id])
  @@map("projects")
}

model ScanSession {
  id                    String        @id @default(uuid()) @db.Char(36)
  project_id            String        @db.Char(36)
  session_token         String        @unique @db.VarChar(32)
  token_expires_at      DateTime
  agent_connected       Boolean       @default(false)
  scan_number           Int
  status                ScanStatus    @default(WAITING_AGENT)
  security_score        Int           @default(0)
  security_grade        String        @default("F") @db.Char(1)
  warning_count         Int           @default(0)
  info_count            Int           @default(0)
  pass_count            Int           @default(0)
  duration_seconds      Int?
  llm_model_used        String?       @db.VarChar(80)
  llm_source            LlmSource?
  cache_hit_count       Int           @default(0)
  gemini_call_count     Int           @default(0)
  fallback_count        Int           @default(0)
  ai_prompt_copied      Int           @default(0)
  error_message         String?       @db.Text
  started_at            DateTime      @default(now())
  completed_at          DateTime?
  project               Project       @relation(fields: [project_id], references: [id], onDelete: Cascade)
  findings              ScanFinding[]

  @@index([project_id])
  @@index([status])
  @@map("scan_sessions")
}

model ScanFinding {
  id                 String        @id @default(uuid()) @db.Char(36)
  scan_session_id    String        @db.Char(36)
  rule_code          String        @db.VarChar(50)
  owasp_category     OwaspCategory
  status_badge       StatusBadge
  severity           Severity
  check_title        String        @db.VarChar(200)
  technical_detail   String        @db.Text
  target_origin      String?       @db.VarChar(120)
  target_url         String?       @db.VarChar(255)
  element_selector   String?       @db.VarChar(300)
  evidence_payload   String?       @db.Text
  plain_explanation  String        @db.Text
  recommendation     String        @db.Text
  ai_fix_prompt      String?       @db.Text
  llm_source         LlmSource     @default(FALLBACK)
  scan_session       ScanSession   @relation(fields: [scan_session_id], references: [id], onDelete: Cascade)

  @@index([scan_session_id])
  @@index([rule_code])
  @@map("scan_findings")
}

model RemediationCache {
  id                Int      @id @default(autoincrement())
  cache_key         String   @unique @db.VarChar(150)
  plain_explanation String   @db.Text
  recommendation    String   @db.Text
  ai_fix_prompt     String?  @db.Text
  model_used        String?  @db.VarChar(80)
  updated_at        DateTime @default(now()) @updatedAt

  @@map("remediation_caches")
}

model AccuracyGroundTruth {
  id               Int           @id @default(autoincrement())
  rule_code        String        @unique @db.VarChar(50)
  owasp_category   OwaspCategory
  scenario_title   String        @db.VarChar(200)
  target_endpoint  String        @db.VarChar(255)
  expected_warning Boolean       @default(true)
  notes            String?       @db.Text
  created_at       DateTime      @default(now())

  @@map("accuracy_ground_truths")
}
```

---

## 13. Coding Convention (Standar Penulisan Kode)

1. **Aturan Penamaan (Naming Conventions):**
   * **File & Komponen React:** `PascalCase` (contoh: `SecurityScoreCard.jsx`, `FindingsTable.jsx`).
   * **File Utilitas, Controller, & Modul OWASP (Node.js):** `camelCase` (contoh: `scoreCalculator.js`, `a01BrokenAccessControl.js`).
   * **Variabel & Fungsi:** `camelCase` (contoh: `verifyOtpCode()`, `isLocalhostTarget()`).
   * **Konstanta & Rule ID:** `UPPER_SNAKE_CASE` (contoh: `MAX_DAILY_SCANS = 5`, `OWASP_A05_ENV_EXPOSED`).
   * **Tabel & Kolom Database:** `snake_case` sesuai skema Prisma di atas.
2. **Standar Respons REST API:**
   Seluruh *endpoint* HTTP pada `vibesec-server` wajib mengembalikan struktur JSON yang konsisten:
   ```json
   {
     "success": true,
     "message": "Pesan status dalam Bahasa Indonesia",
     "data": {},
     "error": null
   }
   ```
3. **Standar Skema Output JSON dari Gemini LLM (`@google/genai`):**
   Saat memanggil rantai model free-tier dari `.env` (`GEMINI_MODELS`), gunakan `responseMimeType: "application/json"` bersama `responseJsonSchema` dengan struktur objek yang memiliki properti:
   * `rule_code` (string)
   * `plain_explanation` (string — penjelasan sederhana berbahasa Indonesia mengapa rentan atau mengapa lulus/aman)
   * `recommendation` (string — langkah perbaikan teknis yang ringkas)
   * `ai_fix_prompt` (string — instruksi *prompt* siap salin untuk memperbaiki celah tersebut di AI Agent, bernilai `null` jika statusnya `LULUS`)

---

## 14. Batasan & Instruksi Ketat untuk AI Coding Agent / Kontributor Lain

> **PERINGATAN KERAS UNTUK AI AGENT (Cursor, Google Antigravity, Copilot, Windsurf, Claude):**
> Patuhi 7 aturan di bawah ini secara mutlak saat menulis kode untuk proyek **VibeSec**:

1. **JANGAN PERNAH MENGIZINKAN URL NON-LOCALHOST:**
   Fungsi validasi URL wajib menolak semua alamat yang bukan `localhost` atau `127.0.0.1`. Jangan pernah membuat opsi untuk memindai domain publik.
2. **MURNI DAST (BLACK-BOX) — JANGAN MEMBUAT PEMINDAI FOLDER LOKAL (SAST):**
   Sesuai revisi dosen pembimbing pada `v2.0.0`, seluruh pemeriksaan dilakukan melalui *Playwright* (DOM, HTTP Header, Cookie, Network Response, dan Client JS Bundle). Jangan meminta input *path* folder lokal dari pengguna.
3. **SENSOR SECRET SEBELUM DIKIRIM KE SERVER:**
   Jika modul `a02CryptoAndClientSecret.js` menemukan *API Key* atau *Token* di bundel JS *Frontend* atau `localStorage`, wajib menyensor karakter bagian tengahnya (contoh: `AIzaSyD...9xYz`) sebelum dikirim melalui WebSocket.
4. **JANGAN MENARUH API KEY GEMINI DI FRONTEND ATAU LOCAL AGENT:**
   Inisialisasi `@google/genai` hanya boleh berada di `vibesec-server/src/config/gemini.js` dan dipanggil dari `vibesec-server/src/services/geminiRemediation.js`.
5. **WAJIB SINGLE-BATCH LLM CALL & CEK CACHE TERLEBIH DAHULU:**
   Sebelum memanggil Gemini API, periksa tabel `remediation_caches`. Gabungkan seluruh temuan yang belum ada di *cache* ke dalam $1$ *request* JSON (jangan pernah memanggil API Gemini di dalam *looping* satu per satu).
6. **PATUHI ACTION BLACKLIST SAAT PLAYWRIGHT BERJALAN:**
   Pada `domDiffPostAuthCrawler.js`, cegah Playwright mengklik elemen yang memiliki teks, `id`, `name`, atau `href` yang mengandung kata `logout`, `keluar`, `signout`, `delete`, `hapus`, `remove`, atau `reset`.
7. **IMPLEMENTASIKAN LOGIKA KUOTA HARIAN & DESAIN LAPORAN SESUAI STANDAR VIBE-SEC:**
   Pastikan `quotaMiddleware.js` mengizinkan kuota tanpa batas untuk `ADMIN` dan batas $5\times$/hari untuk `USER`. Dashboard hasil pemindaian wajib menampilkan *Donut Chart* skor ($0-100\%$), *Grade* (**A–F**), 3 lencana penghitung (**PERINGATAN**, **INFO**, **LULUS**), label kategori **OWASP Top 10**, tabel rincian temuan, modal tombol **Salin Prompt Perbaikan AI**, serta grafik perbandingan **Before vs After**.