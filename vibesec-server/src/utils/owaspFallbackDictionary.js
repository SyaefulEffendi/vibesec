/**
 * Kamus Fallback Template OWASP Top 10:2025 berbahasa Indonesia.
 * Digunakan otomatis apabila VibeSec Agent AI tidak tersedia / terkena rate-limit (NFR Reliability)
 * dan menjadi seed awal tabel remediation_caches.
 */
export const OWASP_FALLBACK_DICTIONARY = {
  // === OWASP A01:2025 — Broken Access Control ===
  'OWASP_A01_AUTH_BYPASS:PERINGATAN': {
    plain_explanation:
      'Halaman atau endpoint API internal tetap bisa dibuka tanpa login (sesi incognito mengembalikan 200 OK berisi data privat). Siapa pun yang menebak URL bisa langsung melihat atau mengubah data pengguna lain.',
    recommendation:
      'Pasang middleware autentikasi pada seluruh route halaman privat dan API backend, lalu arahkan pengunjung tanpa sesi sah ke halaman login atau kembalikan status 401 Unauthorized.',
    ai_fix_prompt:
      'Tambahkan middleware verifikasi sesi/JWT pada seluruh route privat dan API backend yang terdeteksi dapat diakses tanpa login. Pastikan request tanpa token/cookie sah selalu ditolak dengan HTTP 401/403 di backend dan diarahkan ke /login di frontend.',
  },
  'OWASP_A01_AUTH_BYPASS:LULUS': {
    plain_explanation:
      'Halaman dan endpoint privat menolak akses tanpa login dengan benar (diarahkan ke halaman masuk atau merespons 401/403). Kontrol akses dasar berjalan sesuai standar OWASP A01.',
    recommendation:
      'Pertahankan proteksi autentikasi pada setiap endpoint baru dan tambahkan pengujian otorisasi berbasis peran (RBAC) secara berkala.',
    ai_fix_prompt: null,
  },
  'OWASP_A01_CORS_MISCONFIG:PERINGATAN': {
    plain_explanation:
      'Konfigurasi CORS mengizinkan semua asal situs (Access-Control-Allow-Origin: *) atau memantulkan origin sembarang bersama kredensial. Situs berbahaya lain dapat membaca respons API aplikasimu atas nama pengguna.',
    recommendation:
      'Batasi Access-Control-Allow-Origin hanya ke daftar domain frontend resmi (whitelist) dan hindari menggabungkan wildcard (*) dengan Access-Control-Allow-Credentials: true.',
    ai_fix_prompt:
      'Perbaiki konfigurasi CORS di server backend: ganti origin "*" atau refleksi origin bebas dengan daftar whitelist eksplisit dari environment variable CLIENT_ORIGIN, dan hanya aktifkan credentials: true untuk origin terpercaya.',
  },
  'OWASP_A01_CORS_MISCONFIG:LULUS': {
    plain_explanation:
      'Kebijakan CORS sudah membatasi origin yang diizinkan dan tidak membuka akses kredensial ke domain sembarang.',
    recommendation:
      'Pastikan daftar whitelist origin selalu diperbarui saat berpindah dari localhost ke domain produksi.',
    ai_fix_prompt: null,
  },

  // === OWASP A04:2025 — Cryptographic Failures (sebelumnya A02:2021) ===
  'OWASP_A02_CLIENT_SECRET_LEAK:PERINGATAN': {
    plain_explanation:
      'Ditemukan pola API Key atau secret token yang terekspos di kode JavaScript browser atau localStorage/sessionStorage. Siapa pun yang membuka DevTools bisa menyalin kunci rahasia tersebut dan menyalahgunakannya.',
    recommendation:
      'Pindahkan seluruh kunci rahasia/API Key pihak ketiga ke file .env di server backend, buat endpoint proxy di backend, dan segera rotasi (ganti) kunci yang sudah telanjur bocor.',
    ai_fix_prompt:
      'Hapus semua API Key atau secret token yang hardcoded di frontend/bundle JS dan localStorage. Pindahkan pemanggilan API eksternal ke endpoint proxy di server backend yang membaca kunci dari process.env, lalu bersihkan sisa token sensitif dari client storage.',
  },
  'OWASP_A02_CLIENT_SECRET_LEAK:LULUS': {
    plain_explanation:
      'Tidak ditemukan API Key maupun secret token berentropi tinggi yang bocor di bundel JavaScript sisi browser maupun Web Storage.',
    recommendation:
      'Terus simpan semua kunci API eksternal di sisi backend dan hindari menaruh secret di variabel VITE_/REACT_APP_.',
    ai_fix_prompt: null,
  },
  'OWASP_A02_HSTS_MISSING:INFO': {
    plain_explanation:
      'Header Strict-Transport-Security (HSTS) belum dikirim. Pada lingkungan http://localhost hal ini wajar (tidak mengurangi skor), namun saat deploy ke HTTPS produksi HSTS penting agar browser selalu memakai koneksi terenkripsi.',
    recommendation:
      'Aktifkan header Strict-Transport-Security (misal melalui Helmet) pada konfigurasi produksi yang berjalan di atas HTTPS.',
    ai_fix_prompt:
      'Siapkan konfigurasi Helmet/middleware HTTP header di backend agar mengaktifkan Strict-Transport-Security (max-age=31536000; includeSubDomains) secara otomatis ketika NODE_ENV=production dan berjalan di HTTPS.',
  },
  'OWASP_A02_SECRET_IN_URL:PERINGATAN': {
    plain_explanation:
      'Data sensitif (seperti password, token, atau api_key) dikirim melalui parameter query URL (GET). Parameter URL mudah terekam di riwayat browser, log server, dan header Referer.',
    recommendation:
      'Kirim data autentikasi atau token melalui HTTP Header (Authorization: Bearer) atau Request Body (POST) dengan HTTPS, jangan lewat query string.',
    ai_fix_prompt:
      'Ubah pengiriman data sensitif (token/password/api_key) agar tidak lagi memakai query string URL GET. Gunakan request body POST atau header Authorization Bearer serta hapus token dari URL setelah diproses.',
  },
  'OWASP_A02_SECRET_IN_URL:LULUS': {
    plain_explanation:
      'Tidak ada pengiriman password, token, atau kunci rahasia melalui parameter query string URL yang terdeteksi.',
    recommendation:
      'Pertahankan praktik pengiriman kredensial melalui body POST dan header Authorization.',
    ai_fix_prompt: null,
  },

  // === OWASP A05:2025 — Injection (sebelumnya A03:2021) ===
  'OWASP_A03_XSS_REFLECTED_DOM:PERINGATAN': {
    plain_explanation:
      'Input pengguna dipantulkan langsung menjadi elemen HTML aktif di halaman tanpa penyaringan (escaping). Penyerang dapat menyisipkan skrip berbahaya untuk mencuri sesi atau membajak tampilan pengguna lain.',
    recommendation:
      'Lakukan HTML escaping pada seluruh output dinamis, hindari innerHTML / dangerouslySetInnerHTML untuk input pengguna, dan terapkan Content-Security-Policy (CSP).',
    ai_fix_prompt:
      'Perbaiki celah XSS pada elemen dan URL yang terdeteksi: ganti penggunaan innerHTML / dangerouslySetInnerHTML dengan textContent atau rendering teks ter-escape, serta sanitasi input sebelum ditampilkan kembali ke DOM.',
  },
  'OWASP_A03_XSS_REFLECTED_DOM:LULUS': {
    plain_explanation:
      'Payload uji XSS pada form dan parameter URL berhasil di-escape sebagai teks biasa dan tidak merender elemen HTML berbahaya di DOM.',
    recommendation:
      'Tetap hindari manipulasi DOM mentah dengan innerHTML saat menambahkan komponen baru.',
    ai_fix_prompt: null,
  },
  'OWASP_A03_SQLI_ERROR_BASED:PERINGATAN': {
    plain_explanation:
      'Saat menerima karakter kueri khusus, aplikasi membocorkan pesan error sintaks database (SQL/NoSQL). Ini menandakan input pengguna digabung langsung ke dalam kueri database sehingga rentan terhadap SQL Injection.',
    recommendation:
      'Gunakan Parameterized Query / Prepared Statements atau ORM (seperti Prisma) tanpa concatenasi string SQL, serta sembunyikan pesan error mentah database dari respons API.',
    ai_fix_prompt:
      'Perbaiki potensi SQL/NoSQL Injection pada endpoint yang terdeteksi: ubah seluruh kueri yang menggabungkan string input pengguna menjadi parameterized query / prepared statement (atau metode aman ORM), dan pastikan global error handler tidak mengembalikan detail error database ke klien.',
  },
  'OWASP_A03_SQLI_ERROR_BASED:LULUS': {
    plain_explanation:
      'Tidak ditemukan kebocoran pesan error sintaks database maupun perilaku error-based SQL/NoSQL Injection saat form dan endpoint diuji.',
    recommendation:
      'Terus gunakan parameterized query/ORM untuk seluruh operasi database.',
    ai_fix_prompt: null,
  },

  // === OWASP A02:2025 — Security Misconfiguration (sebelumnya A05:2021) ===
  'OWASP_A05_SECURITY_HEADERS:PERINGATAN': {
    plain_explanation:
      'Satu atau beberapa HTTP Security Header penting (seperti Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, atau Referrer-Policy) belum dipasang, sehingga aplikasi lebih rentan terhadap clickjacking dan penyisipan skrip.',
    recommendation:
      'Pasang middleware keamanan header (seperti helmet di Express) untuk mengirim CSP, X-Frame-Options: DENY/SAMEORIGIN, X-Content-Type-Options: nosniff, dan Referrer-Policy.',
    ai_fix_prompt:
      'Pasang dan konfigurasikan middleware keamanan HTTP header (misalnya helmet di Express) agar setiap respons menyertakan Content-Security-Policy, X-Frame-Options: DENY, X-Content-Type-Options: nosniff, dan Referrer-Policy: no-referrer.',
  },
  'OWASP_A05_SECURITY_HEADERS:LULUS': {
    plain_explanation:
      'Seluruh HTTP Security Headers utama (CSP, X-Frame-Options, X-Content-Type-Options, dan Referrer-Policy) sudah aktif pada respons server.',
    recommendation:
      'Tinjau kebijakan CSP secara berkala agar tetap ketat tanpa directive unsafe-inline jika memungkinkan.',
    ai_fix_prompt: null,
  },
  'OWASP_A05_SENSITIVE_FILE_EXPOSED:PERINGATAN': {
    plain_explanation:
      'File sensitif (seperti /.env, /.git/config, backup SQL, atau file konfigurasi internal) dapat diunduh langsung melalui URL lokal. File ini sering berisi password database dan kunci rahasia.',
    recommendation:
      'Blokir akses publik terhadap file bertitik (dotfiles) serta file backup di konfigurasi web server/static middleware, dan pastikan folder public hanya berisi aset frontend.',
    ai_fix_prompt:
      'Tutup eksposur file sensitif di server: pastikan express.static atau web server hanya melayani folder aset publik (dist/public), blokir akses ke /.env, /.git, *.sql, dan nonaktifkan directory listing.',
  },
  'OWASP_A05_SENSITIVE_FILE_EXPOSED:LULUS': {
    plain_explanation:
      'Path file sensitif (/.env, /.git/config, /backup.sql, /phpinfo.php) dan directory listing tidak terekspos dari sisi luar.',
    recommendation:
      'Pertahankan pemisahan ketat antara direktori kode/konfigurasi server dan folder aset publik.',
    ai_fix_prompt: null,
  },
  'OWASP_A05_VERBOSE_ERROR:PERINGATAN': {
    plain_explanation:
      'Server menampilkan stack trace teknis atau crash beruntun saat menerima input tidak terduga. Informasi lokasi file dan library di stack trace mempermudah penyerang memetakan celah sistem.',
    recommendation:
      'Tambahkan global error handler yang mencatat detail error hanya di log server dan mengembalikan pesan kesalahan umum yang ramah ke pengguna.',
    ai_fix_prompt:
      'Tambahkan global error-handling middleware dan validasi input di backend agar kesalahan tidak menyebabkan server crash dan respons error ke klien tidak pernah menampilkan stack trace atau path file internal.',
  },

  // === OWASP A07:2025 — Authentication Failures ===
  'OWASP_A07_COOKIE_FLAGS:PERINGATAN': {
    plain_explanation:
      'Cookie sesi login tidak mengaktifkan atribut HttpOnly atau SameSite. Tanpa HttpOnly, cookie dapat dicuri lewat JavaScript jika terjadi XSS; tanpa SameSite, sesi lebih rentan terhadap serangan CSRF.',
    recommendation:
      'Aktifkan opsi httpOnly: true dan sameSite: "lax" (atau "strict") pada konfigurasi session/cookie di server backend.',
    ai_fix_prompt:
      'Perbaiki konfigurasi cookie sesi autentikasi di backend: set httpOnly: true, sameSite: "lax" (atau "strict"), dan secure: process.env.NODE_ENV === "production" agar sesi terlindung dari pencurian XSS dan CSRF.',
  },
  'OWASP_A07_COOKIE_SECURE_LOCAL:INFO': {
    plain_explanation:
      'Cookie sesi belum memiliki flag Secure. Di lingkungan http://localhost hal ini normal agar cookie tetap bekerja tanpa HTTPS, namun wajib diaktifkan saat aplikasi masuk ke produksi HTTPS.',
    recommendation:
      'Set opsi secure: process.env.NODE_ENV === "production" pada cookie sesi agar otomatis aktif ketika berjalan di HTTPS.',
    ai_fix_prompt:
      'Pastikan konfigurasi cookie sesi memakai secure: process.env.NODE_ENV === "production" sehingga saat deploy ke HTTPS cookie tidak pernah dikirim melalui koneksi HTTP biasa.',
  },
  'OWASP_A07_COOKIE_FLAGS:LULUS': {
    plain_explanation:
      'Cookie sesi autentikasi telah dilindungi dengan atribut HttpOnly dan SameSite sesuai praktik terbaik OWASP A07.',
    recommendation:
      'Pastikan flag Secure ikut diaktifkan ketika aplikasi dipublikasikan menggunakan HTTPS.',
    ai_fix_prompt: null,
  },
  'OWASP_A07_LOGIN_RATE_LIMIT:PERINGATAN': {
    plain_explanation:
      'Endpoint login menerima percobaan masuk gagal berulang kali tanpa pembatasan (tidak mengembalikan 429 Too Many Requests). Hal ini membuka celah serangan brute-force tebak password.',
    recommendation:
      'Pasang rate limiter (misal express-rate-limit) pada endpoint login, misalnya maksimal 5–10 percobaan gagal per 15 menit per IP/akun.',
    ai_fix_prompt:
      'Tambahkan rate limiting pada endpoint POST login menggunakan express-rate-limit (misalnya maksimal 5 percobaan per 15 menit per IP) dan kembalikan HTTP 429 Too Many Requests beserta pesan bahasa Indonesia saat batas terlampaui.',
  },
  'OWASP_A07_LOGIN_RATE_LIMIT:LULUS': {
    plain_explanation:
      'Endpoint login menerapkan pembatasan percobaan (rate limiting) sehingga terlindung dari serangan brute-force otomatis.',
    recommendation:
      'Pertahankan batas percobaan yang wajar dan kombinasikan dengan kebijakan password minimal 8 karakter.',
    ai_fix_prompt: null,
  },
  'OWASP_A07_AUTH_FORM_HYGIENE:PERINGATAN': {
    plain_explanation:
      'Form autentikasi memiliki input kata sandi yang tidak menggunakan type="password" atau tidak dikonfigurasi dengan benar sehingga kata sandi terlihat jelas di layar.',
    recommendation:
      'Pastikan seluruh kolom kata sandi menggunakan <input type="password"> dengan atribut autocomplete yang sesuai (current-password atau new-password).',
    ai_fix_prompt:
      'Perbaiki form login/registrasi: pastikan input password memakai type="password" dan atribut autocomplete="current-password" (atau "new-password" pada form pendaftaran/reset).',
  },

  // === LOCAL SAST (WHITE-BOX CODE ANALYSIS — Hybrid Mode v3.0.0) ===
  'SAST_A01_CORS_WILDCARD:PERINGATAN': {
    plain_explanation:
      'Kode server mengonfigurasi CORS secara bebas (origin "*" atau memantulkan req.headers.origin) bersama kredensial aktif. Situs asing bisa mengakses API atas nama pengguna yang sedang login.',
    recommendation:
      '1. Ganti konfigurasi origin wildcard/refleksi bebas dengan whitelist dari process.env.CLIENT_ORIGIN. 2. Hanya izinkan credentials: true untuk origin terpercaya.',
    ai_fix_prompt:
      'Perbaiki konfigurasi CORS pada file dan baris yang terdeteksi SAST: ganti origin "*" atau refleksi req.headers.origin bebas dengan daftar whitelist eksplisit dari environment variable CLIENT_ORIGIN. Tunjukkan diff perubahannya.',
  },
  'SAST_A02_HARDCODED_SECRET:PERINGATAN': {
    plain_explanation:
      'Ditemukan API Key, token rahasia, atau password yang ditulis langsung (hardcoded) di dalam kode sumber proyek. Jika kode didorong ke GitHub atau dibundel ke frontend, kunci rahasia langsung bocor.',
    recommendation:
      '1. Pindahkan kunci rahasia tersebut ke file .env (dan pastikan .env masuk .gitignore). 2. Baca kunci via process.env / env(). 3. Segera rotasi kunci yang sudah telanjur tertulis di kode.',
    ai_fix_prompt:
      'Hapus secret/API key yang hardcoded pada file dan baris yang terdeteksi SAST. Ganti dengan pembacaan environment variable dari .env, tambahkan nama variabelnya ke .env.example tanpa nilai asli, dan tunjukkan diff-nya.',
  },
  'SAST_A02_HARDCODED_SECRET:LULUS': {
    plain_explanation:
      'Pemindaian statis (Local SAST) tidak menemukan hardcoded API Key maupun string rahasia berentropi tinggi pada kode sumber proyek.',
    recommendation:
      'Pertahankan penyimpanan seluruh kredensial di file .env yang diabaikan oleh .gitignore.',
    ai_fix_prompt: null,
  },
  'SAST_A03_XSS_DANGEROUS_SINK:PERINGATAN': {
    plain_explanation:
      'Kode menggunakan sink HTML mentah (seperti dangerouslySetInnerHTML, innerHTML, v-html, atau {!! ... !!}) yang langsung menyisipkan teks sebagai HTML tanpa penyaringan, membuka celah Cross-Site Scripting (XSS).',
    recommendation:
      '1. Ganti dangerouslySetInnerHTML / innerHTML dengan render teks biasa ({variabel} di React atau textContent). 2. Jika wajib merender HTML, sanitasi lebih dulu dengan DOMPurify.',
    ai_fix_prompt:
      'Perbaiki potensi XSS pada file dan baris yang terdeteksi SAST: hapus penggunaan dangerouslySetInnerHTML / innerHTML / v-html untuk data dinamis dan ganti dengan rendering teks aman yang otomatis di-escape (atau sanitasi DOMPurify bila HTML memang diperlukan). Tunjukkan diff-nya.',
  },
  'SAST_A03_XSS_DANGEROUS_SINK:LULUS': {
    plain_explanation:
      'Tidak ditemukan penggunaan sink HTML berbahaya tanpa sanitasi (dangerouslySetInnerHTML, innerHTML, v-html) pada kode sumber yang dipindai.',
    recommendation:
      'Terus gunakan auto-escaping bawaan framework (JSX / Blade {{ }}) untuk seluruh output dinamis.',
    ai_fix_prompt: null,
  },
  'SAST_A03_RAW_SQL_CONCAT:PERINGATAN': {
    plain_explanation:
      'Kueri SQL pada kode sumber menggabungkan variabel input langsung ke dalam string SQL menggunakan template literal atau operator "+". Pola ini sangat rentan terhadap SQL Injection.',
    recommendation:
      '1. Ubah kueri string mentah menjadi Parameterized Query / Prepared Statements (tanda ? atau $1). 2. Atau gunakan metode aman ORM seperti Prisma/Eloquent tanpa raw string interpolation.',
    ai_fix_prompt:
      'Perbaiki potensi SQL Injection pada file dan baris yang terdeteksi SAST: ubah kueri SQL yang menggabungkan variabel string langsung menjadi parameterized query / prepared statement atau metode ORM yang aman tanpa mengubah fungsionalitas lain. Tunjukkan diff-nya.',
  },
  'SAST_A03_RAW_SQL_CONCAT:LULUS': {
    plain_explanation:
      'Pemindaian AST/kode tidak menemukan pola concatenasi variabel langsung ke dalam raw SQL query.',
    recommendation:
      'Pertahankan penggunaan parameterized query dan ORM pada seluruh akses database.',
    ai_fix_prompt: null,
  },
  'SAST_A03_CODE_EXEC_SINK:PERINGATAN': {
    plain_explanation:
      'Kode memanggil fungsi eksekusi dinamis berbahaya seperti eval(), new Function(), atau child_process.exec() dengan input variabel. Jika input bisa dikontrol pengguna, penyerang dapat menjalankan perintah sistem (RCE).',
    recommendation:
      '1. Hapus penggunaan eval() / new Function() dan ganti dengan JSON.parse() atau logika deterministik. 2. Gunakan execFile() dengan argumen array terpisah bila memanggil perintah OS.',
    ai_fix_prompt:
      'Hapus penggunaan fungsi eksekusi berbahaya (eval / new Function / exec dengan string interpolasi) pada file dan baris yang terdeteksi SAST, lalu ganti dengan alternatif aman tanpa mengubah logika fitur. Tunjukkan diff-nya.',
  },
  'SAST_A05_DEBUG_MISCONFIG:PERINGATAN': {
    plain_explanation:
      'Konfigurasi debug produksi aktif (misalnya APP_DEBUG=true atau eksposur error mentah) terdeteksi di file proyek. Saat aplikasi tayang, mode debug dapat membocorkan kredensial dan struktur internal.',
    recommendation:
      '1. Set APP_DEBUG=false untuk lingkungan produksi. 2. Pastikan file .env tidak pernah masuk ke repositori publik.',
    ai_fix_prompt:
      'Amankan konfigurasi debug pada file dan baris yang terdeteksi SAST: nonaktifkan mode debug untuk lingkungan produksi dan pastikan detail stack trace tidak dikirim ke respons klien. Tunjukkan diff-nya.',
  },
  'SAST_A07_INSECURE_COOKIE_CODE:PERINGATAN': {
    plain_explanation:
      'Kode pengaturan cookie sesi di server secara eksplisit mematikan HttpOnly (httpOnly: false) atau mengatur Set-Cookie tanpa atribut keamanan HttpOnly & SameSite.',
    recommendation:
      '1. Set httpOnly: true dan sameSite: "lax" (atau "strict") pada konfigurasi cookie/session. 2. Aktifkan secure: process.env.NODE_ENV === "production".',
    ai_fix_prompt:
      'Perbaiki konfigurasi cookie sesi pada file dan baris yang terdeteksi SAST: aktifkan HttpOnly dan SameSite=Lax (serta Secure saat NODE_ENV=production) agar cookie sesi terlindungi dari XSS dan CSRF. Tunjukkan diff-nya.',
  },

  // === OWASP A03:2025 — Software Supply Chain Failures (Local SAST) ===
  'SAST_A03_SUSPICIOUS_LIFECYCLE_SCRIPT:PERINGATAN': {
    plain_explanation:
      'Manifest proyek (package.json/composer.json) berisi skrip instalasi (preinstall/postinstall) yang mengunduh dan mengeksekusi perintah jarak jauh (curl/wget/PowerShell). Pola ini sering digunakan pada serangan supply chain untuk menanam malware saat npm install.',
    recommendation:
      '1. Hapus segera perintah unduh-dan-eksekusi dari lifecycle script. 2. Audit seluruh commit dan dependensi terbaru proyek. 3. Jalankan npm ci --ignore-scripts bila ragu dengan paket pihak ketiga.',
    ai_fix_prompt:
      'Hapus perintah berbahaya pada lifecycle script di manifest (package.json/composer.json) pada file dan baris yang terdeteksi SAST. Ganti dengan skrip build lokal yang aman tanpa mengunduh payload remote, lalu tunjukkan diff-nya.',
  },
  'SAST_A03_VULNERABLE_DEPENDENCY:PERINGATAN': {
    plain_explanation:
      'Proyek menggunakan versi library pihak ketiga yang diketahui memiliki celah keamanan kritis (CVE publik). Penyerang dapat mengeksploitasi celah pada library tersebut tanpa harus menembus kode buatanmu sendiri.',
    recommendation:
      '1. Naikkan versi paket yang terdampak ke versi aman terbaru yang disarankan pada bukti teknis. 2. Jalankan npm install / composer update untuk memperbarui lockfile. 3. Jalankan npm audit untuk memastikan tidak ada celah transitif tersisa.',
    ai_fix_prompt:
      'Perbarui versi dependensi rentan CVE pada file manifest dan baris yang terdeteksi SAST ke versi aman yang direkomendasikan tanpa memecah kompatibilitas fitur proyek. Sertakan perintah pembaruan lockfile dan tunjukkan diff-nya.',
  },
  'SAST_A03_UNPINNED_DEPENDENCY:PERINGATAN': {
    plain_explanation:
      'Dependensi pada file manifest menggunakan versi mengambang (*, latest, dev-master, rentang tanpa batas atas) atau mengambil paket lewat protokol HTTP tidak terenkripsi. Jika suatu saat paket di-update dengan kode berbahaya atau breaking change, proyek langsung terdampak otomatis.',
    recommendation:
      '1. Ganti wildcard (* / latest / >=) dengan rentang semver terkunci (misalnya ^1.2.3 atau versi eksak ==1.2.3 di Python). 2. Gunakan hanya registry HTTPS resmi. 3. Pastikan lockfile ikut disimpan di repositori.',
    ai_fix_prompt:
      'Kunci versi dependensi yang masih mengambang (* / latest / unpinned / HTTP) pada file manifest dan baris yang terdeteksi SAST menjadi versi semver stabil terbaru yang terkunci aman. Tunjukkan diff-nya.',
  },
  'SAST_A03_MISSING_LOCKFILE:PERINGATAN': {
    plain_explanation:
      'Proyek mendeklarasikan daftar library di package.json atau composer.json tanpa menyertakan file lock (package-lock.json, yarn.lock, pnpm-lock.yaml, atau composer.lock). Tanpa lockfile, setiap instalasi bisa menarik sub-dependensi berbeda dan rentan serangan rantai pasok.',
    recommendation:
      '1. Jalankan npm install (atau yarn/pnpm install / composer update) untuk membuat lockfile resmi. 2. Pastikan lockfile tidak dimasukkan ke .gitignore dan ikut di-commit ke Git. 3. Gunakan npm ci pada server produksi/Docker.',
    ai_fix_prompt:
      'Periksa konfigurasi .gitignore dan pastikan lockfile dependensi (package-lock.json / composer.lock) tidak diabaikan, lalu berikan langkah membuat lockfile deterministik dan memperbarui Dockerfile agar memakai npm ci bila sesuai.',
  },
  'SAST_A03_SUPPLY_CHAIN_MANIFEST:LULUS': {
    plain_explanation:
      'Manifest dependensi proyek (package.json / composer.json / requirements.txt) telah terkunci dengan baik, memiliki lockfile, bebas dari paket CVE kritis yang terdeteksi, serta tidak mengandung skrip instalasi berbahaya.',
    recommendation:
      'Pertahankan penggunaan lockfile dan jalankan audit dependensi (npm audit / composer audit) secara berkala sebelum rilis.',
    ai_fix_prompt: null,
  },

  // === OWASP A08:2025 — Software or Data Integrity Failures (Hybrid DAST + Local SAST) ===
  'OWASP_A08_INSECURE_REMOTE_SCRIPT:PERINGATAN': {
    plain_explanation:
      'Halaman aplikasi memuat file JavaScript dari server eksternal menggunakan HTTP biasa tanpa enkripsi HTTPS. Pihak di jaringan yang sama dapat menyisipkan skrip berbahaya saat file sedang diunduh (Man-in-the-Middle).',
    recommendation:
      '1. Ubah seluruh URL skrip eksternal ke HTTPS. 2. Tambahkan atribut Subresource Integrity (integrity="sha384-..." dan crossorigin="anonymous"). 3. Lebih aman lagi bila library diinstal lewat npm/bundel lokal.',
    ai_fix_prompt:
      'Ubah tag <script> eksternal HTTP yang terdeteksi menjadi HTTPS lengkap dengan atribut integrity="sha384-..." dan crossorigin="anonymous", atau pasang library secara lokal via npm agar dibundel tanpa CDN tidak terenkripsi. Tunjukkan diff-nya.',
  },
  'OWASP_A08_MISSING_SRI:PERINGATAN': {
    plain_explanation:
      'Aplikasi memuat skrip atau stylesheet statis dari CDN eksternal tanpa atribut Subresource Integrity (integrity="sha384-..."). Jika CDN pihak ketiga diretas, kode berbahaya akan ikut dijalankan di browser pengguna tanpa peringatan.',
    recommendation:
      '1. Tambahkan atribut integrity="sha384-..." dan crossorigin="anonymous" sesuai hash resmi CDN. 2. Atau instal paket melalui npm/Vite agar seluruh aset dibundel lokal dari server sendiri.',
    ai_fix_prompt:
      'Tambahkan atribut Subresource Integrity (integrity="sha384-..." dan crossorigin="anonymous") pada tag <script>/<link> CDN eksternal yang terdeteksi, atau pindahkan library tersebut ke dependensi lokal (npm) agar tidak bergantung pada CDN tanpa verifikasi hash. Tunjukkan diff-nya.',
  },
  'OWASP_A08_UNTRUSTED_SERIALIZED_DATA:PERINGATAN': {
    plain_explanation:
      'Ditemukan objek serialisasi mentah (seperti PHP Serialized Object, Java stream, atau Python Pickle) di cookie atau penyimpanan browser klien. Jika pengguna memodifikasi string tersebut dan server men-deserialisasinya, penyerang dapat memicu Remote Code Execution.',
    recommendation:
      '1. Ganti format serialisasi objek mentah dengan JSON biasa (JSON.parse/json_decode). 2. Simpan state sensitif di server dan kirimkan hanya session ID acak dalam cookie HttpOnly.',
    ai_fix_prompt:
      'Hapus penggunaan serialisasi objek mentah (PHP serialize / Java / Pickle) pada cookie atau Web Storage yang terdeteksi. Ganti dengan format JSON aman yang divalidasi skemanya atau simpan sesi di server dengan ID acak bertanda tangan. Tunjukkan diff-nya.',
  },
  'OWASP_A08_SUBRESOURCE_INTEGRITY:LULUS': {
    plain_explanation:
      'Pemeriksaan runtime tidak menemukan skrip/stylesheet CDN eksternal tanpa Subresource Integrity (SRI), skrip eksternal HTTP biasa, maupun objek serialisasi mentah pada sisi browser.',
    recommendation:
      'Pertahankan pembundelan aset secara lokal atau selalu sertakan atribut integrity & crossorigin setiap kali memakai CDN eksternal.',
    ai_fix_prompt: null,
  },
  'SAST_A08_MISSING_SRI:PERINGATAN': {
    plain_explanation:
      'File HTML/template proyek memuat skrip atau stylesheet statis dari CDN eksternal tanpa atribut Subresource Integrity (integrity="sha384-...") atau lewat HTTP biasa, sehingga rentan jika CDN disusupi.',
    recommendation:
      '1. Tambahkan atribut integrity="sha384-..." dan crossorigin="anonymous" pada tag CDN tersebut. 2. Pastikan protokolnya HTTPS atau bundel asetnya secara lokal via Vite/npm.',
    ai_fix_prompt:
      'Perbaiki tag <script>/<link> eksternal pada file dan baris yang terdeteksi SAST: pastikan memakai HTTPS dan tambahkan atribut integrity="sha384-..." serta crossorigin="anonymous" (atau pindahkan ke dependensi lokal). Tunjukkan diff-nya.',
  },
  'SAST_A08_UNSAFE_DESERIALIZATION:PERINGATAN': {
    plain_explanation:
      'Kode sumber memanggil fungsi deserialisasi atau evaluasi objek tidak aman (seperti PHP unserialize(), Python pickle.loads()/yaml.load(), atau Node node-serialize/vm.runInNewContext). Jika input berasal dari pengguna, celah ini dapat dimanfaatkan untuk menjalankan kode berbahaya (RCE).',
    recommendation:
      '1. Ganti dengan format pertukaran data aman seperti JSON (json_decode / JSON.parse / yaml.safe_load). 2. Pada PHP, bila terpaksa memakai unserialize(), wajib sertakan ["allowed_classes" => false].',
    ai_fix_prompt:
      'Ganti pemanggilan fungsi deserialisasi tidak aman pada file dan baris yang terdeteksi SAST dengan parser data aman (JSON.parse / json_decode / yaml.safe_load atau ["allowed_classes" => false] pada PHP) beserta validasi skema input. Tunjukkan diff-nya.',
  },
  'SAST_A08_JWT_NONE_ALG:PERINGATAN': {
    plain_explanation:
      'Kode autentikasi JWT mengizinkan algoritma "none" tanpa tanda tangan kriptografi. Penyerang dapat membuat token palsu dengan hak akses Admin tanpa mengetahui kunci rahasia server.',
    recommendation:
      '1. Hapus "none" dari daftar algoritma JWT yang diizinkan. 2. Tetapkan algoritma kriptografi eksplisit yang kuat seperti HS256 atau RS256 saat memanggil jwt.verify().',
    ai_fix_prompt:
      'Perbaiki konfigurasi verifikasi/penandatanganan JWT pada file dan baris yang terdeteksi SAST: hapus algoritma "none" dan tetapkan secara eksplisit algorithms: ["HS256"] (atau RS256) dengan kunci rahasia kuat dari process.env.JWT_SECRET. Tunjukkan diff-nya.',
  },
  'SAST_A08_INTEGRITY_CHECK:LULUS': {
    plain_explanation:
      'Analisis kode lokal (Local SAST) tidak menemukan aset CDN eksternal tanpa SRI, fungsi deserialisasi tidak aman, maupun konfigurasi JWT algoritma "none".',
    recommendation:
      'Pertahankan penggunaan JSON tervalidasi, SRI untuk aset eksternal, serta algoritma tanda tangan JWT yang eksplisit.',
    ai_fix_prompt: null,
  },

  // === OWASP A09:2025 — Security Logging and Alerting Failures (Hybrid DAST + Local SAST) ===
  'OWASP_A09_BROWSER_CONSOLE_SECRET_LEAK:PERINGATAN': {
    plain_explanation:
      'Aplikasi mencetak token autentikasi, API Key, atau kredensial langsung ke Console Browser (console.log/console.error) saat dijalankan. Siapa pun yang membuka DevTools dapat langsung melihat rahasia tersebut.',
    recommendation:
      '1. Hapus seluruh console.log debug yang mencetak token, password, atau respons autentikasi. 2. Pastikan data sensitif selalu disensor sebelum dicatat ke log.',
    ai_fix_prompt:
      'Hapus semua pemanggilan console.log/console.error di frontend yang mencetak token, API Key, atau kredensial pengguna saat runtime sesuai bukti pada laporan VibeSec. Tunjukkan diff-nya.',
  },
  'OWASP_A09_RUNTIME_LOGGING_HYGIENE:LULUS': {
    plain_explanation:
      'Pemeriksaan output Console Browser selama pemindaian runtime tidak menemukan kebocoran password, OTP, JWT, maupun API Key.',
    recommendation:
      'Tetap hindari meninggalkan console.log debug yang memuat objek pengguna atau header autentikasi sebelum rilis.',
    ai_fix_prompt: null,
  },
  'SAST_A09_SENSITIVE_LOG_EXPOSURE:PERINGATAN': {
    plain_explanation:
      'Kode sumber mencetak variabel sensitif (seperti password, OTP, token, API Key, header Authorization/Cookie, atau req.body pada handler autentikasi) ke console/logger. Jika file log diakses pihak tidak berwenang, akun pengguna langsung terancam.',
    recommendation:
      '1. Hapus variabel password/token/OTP/secret dari pernyataan console.log atau logger. 2. Catat hanya metadata non-sensitif seperti userId, nama event, timestamp, dan alamat IP.',
    ai_fix_prompt:
      'Hapus pencetakan variabel sensitif (password/token/OTP/secret/req.body) dari pernyataan log pada file dan baris yang terdeteksi SAST. Jika log tetap dibutuhkan untuk debugging, catat hanya ID peristiwa non-sensitif tanpa nilai kredensial. Tunjukkan diff-nya.',
  },
  'SAST_A09_MISSING_AUTH_FAILURE_LOGGING:INFO': {
    plain_explanation:
      'Handler login backend menolak percobaan masuk yang gagal (HTTP 401), tetapi belum mencatat peristiwa kegagalan tersebut di log keamanan server. Tanpa catatan audit, serangan brute-force atau credential stuffing sulit terdeteksi.',
    recommendation:
      '1. Tambahkan pencatatan log keamanan (console.warn / logger.warn) pada cabang login gagal dengan mencantumkan IP, timestamp, dan alasan gagal. 2. Jangan pernah mencatat password yang diketik pengguna.',
    ai_fix_prompt:
      'Tambahkan logging keamanan terstruktur (mis. console.warn / logger.warn) pada cabang kegagalan login (HTTP 401) di file dan baris yang terdeteksi SAST dengan mencatat timestamp, alamat IP, dan jenis peristiwa tanpa pernah mencetak password atau token pengguna. Tunjukkan diff-nya.',
  },
  'SAST_A09_LOGGING_AUDIT:LULUS': {
    plain_explanation:
      'Analisis kode lokal (Local SAST) tidak menemukan kebocoran variabel password/token/OTP di pernyataan log dan seluruh handler autentikasi telah memiliki pencatatan yang memadai.',
    recommendation:
      'Pertahankan pemisahan ketat antara audit log keamanan dan data rahasia, serta pertimbangkan notifikasi anomali untuk percobaan login gagal berulang.',
    ai_fix_prompt: null,
  },
};

export function getFallbackRemediation(ruleCode, statusBadge) {
  const exactKey = `${ruleCode}:${statusBadge}`;
  if (OWASP_FALLBACK_DICTIONARY[exactKey]) {
    return OWASP_FALLBACK_DICTIONARY[exactKey];
  }

  if (statusBadge === 'LULUS') {
    return {
      plain_explanation:
        'Pengujian otomatis VibeSec menyatakan komponen ini memenuhi pemeriksaan keamanan dasar pada kategori OWASP terkait.',
      recommendation:
        'Pertahankan konfigurasi ini dan lakukan pemindaian ulang setiap kali ada perubahan fitur.',
      ai_fix_prompt: null,
    };
  }

  return {
    plain_explanation:
      'Ditemukan potensi kelemahan keamanan runtime pada target aplikasi lokal yang perlu ditinjau sebelum deployment.',
    recommendation:
      'Tinjau bukti teknis (URL, header, atau selector elemen) dan terapkan kontrol keamanan sesuai standar OWASP Top 10:2025.',
    ai_fix_prompt: `Perbaiki temuan keamanan dengan kode rule ${ruleCode} sesuai praktik terbaik OWASP Top 10:2025 berdasarkan bukti teknis pada laporan VibeSec.`,
  };
}
