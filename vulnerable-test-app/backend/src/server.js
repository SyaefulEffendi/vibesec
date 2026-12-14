import crypto from 'node:crypto';
import express from 'express';

/**
 * TugasKu — Vulnerable Test App Backend (PORT 5000, bound strictly to 127.0.0.1)
 * Aplikasi uji lokal terkontrol untuk pengujian akurasi DAST (Precision/Recall/F1)
 * dan demo Before vs After pada Sidang Tugas Akhir VibeSec.
 *
 * Jalankan mode rentan (Before) : npm run dev:test-be
 * Jalankan mode aman   (After)  : SECURE_MODE=true npm run dev:test-be
 */
const app = express();
const PORT = Number(process.env.TEST_APP_PORT || 5000);
const HOST = '127.0.0.1';
const SECURE_MODE = process.env.SECURE_MODE === 'true';

const ALLOWED_ORIGINS = new Set(['http://localhost:3000', 'http://127.0.0.1:3000']);

// In-memory state (aman, tidak menyentuh DB produksi apa pun)
const activeSessions = new Map();
const loginAttemptsByIp = new Map();

const DEMO_USERS = [
  {
    id: 1,
    username: 'budi',
    name: 'Budi Santoso',
    email: 'budi@kampus.ac.id',
    password: 'Mahasiswa2026',
    role: 'STUDENT',
    nim: '230102001',
  },
  {
    id: 2,
    username: 'admin',
    name: 'Dosen Penguji',
    email: 'dosen@kampus.ac.id',
    password: 'DosenPassword2026',
    role: 'ADMIN',
    nim: 'NIP-19880101',
  },
];

let tasks = [
  { id: 1, title: 'Implementasi OWASP Top 10 DAST', course: 'Keamanan Informasi', status: 'Selesai' },
  { id: 2, title: 'Laporan Praktikum Jaringan Komputer', course: 'Jarkom', status: 'Proses' },
  { id: 3, title: 'Slide Sidang Tugas Akhir D3 TI', course: 'Tugas Akhir', status: 'Proses' },
];

const comments = [
  { id: 1, author: 'Budi', text: 'Selamat datang di forum tugas TugasKu!' },
];

function parseCookies(cookieHeader = '') {
  const map = {};
  for (const part of String(cookieHeader).split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      map[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return map;
}

function getSessionUser(req) {
  const cookies = parseCookies(req.headers.cookie);
  const sid = cookies.tugasku_sid;
  if (!sid) return null;
  return activeSessions.get(sid) || null;
}

// === OWASP A05: HTTP Security Headers ===
app.use((req, res, next) => {
  if (SECURE_MODE) {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'"
    );
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
  }
  next();
});

// === OWASP A01: CORS Misconfiguration ===
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (SECURE_MODE) {
    if (origin && ALLOWED_ORIGINS.has(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    }
  } else {
    // Sengaja rentan: memantulkan origin sembarang bersama credentials: true
    res.setHeader('Access-Control-Allow-Origin', origin || '*');
    res.setHeader('Access-Control-Allow-Credentials', 'true');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  return next();
});

app.use(express.json());
app.use(express.urlencoded({ extended: false }));

app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    app: 'TugasKu Vulnerable Test App Backend',
    secureMode: SECURE_MODE,
    boundHost: HOST,
    port: PORT,
  });
});

// === OWASP A05: Sensitive File Exposure (/.env & /.git/config) ===
app.get('/.env', (_req, res) => {
  if (SECURE_MODE) return res.status(404).json({ error: 'Not found' });
  res.type('text/plain').send(
    [
      '# DUMMY LOCAL TEST ENV (HANYA UNTUK BENCHMARK DAST VIBESEC)',
      'APP_NAME=TugasKuDummy',
      'DB_HOST=127.0.0.1',
      'DB_USER=root',
      'DB_PASSWORD=dummy_local_password_for_dast_test',
      'JWT_SECRET=dummy_test_secret_not_real_001',
    ].join('\n')
  );
});

app.get('/.git/config', (_req, res) => {
  if (SECURE_MODE) return res.status(404).json({ error: 'Not found' });
  res.type('text/plain').send(
    [
      '[core]',
      '\trepositoryformatversion = 0',
      '\tfilemode = false',
      '\tbare = false',
      '[remote "origin"]',
      '\turl = http://localhost/dummy/tugasku.git',
    ].join('\n')
  );
});

// === OWASP A07: Auth Login (Insecure Cookie Flags + Missing Rate Limit) ===
app.post('/api/auth/login', (req, res) => {
  const ip = req.ip || '127.0.0.1';

  if (SECURE_MODE) {
    const now = Date.now();
    const attempts = (loginAttemptsByIp.get(ip) || []).filter((ts) => now - ts < 60_000);
    if (attempts.length >= 5) {
      res.setHeader('Retry-After', '60');
      res.setHeader('X-RateLimit-Limit', '5');
      res.setHeader('X-RateLimit-Remaining', '0');
      return res.status(429).json({
        success: false,
        message: 'Terlalu banyak percobaan login. Coba lagi nanti.',
      });
    }
    attempts.push(now);
    loginAttemptsByIp.set(ip, attempts);
    res.setHeader('X-RateLimit-Limit', '5');
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, 5 - attempts.length)));
  }

  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');

  // Simulasi SQLi error di form login jika mode rentan menerima quote SQL
  if (!SECURE_MODE && (/['"]\s*(or|and)\s/i.test(email) || email.includes('--') || /\$gt/i.test(email))) {
    return res.status(500).json({
      success: false,
      error: `SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax near '${email}' at line 1`,
    });
  }

  const user = DEMO_USERS.find((u) => u.email === email && u.password === password);
  if (!user) {
    return res.status(401).json({ success: false, message: 'Email atau password salah.' });
  }

  const sid = crypto.randomBytes(16).toString('hex');
  activeSessions.set(sid, {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    nim: user.nim,
  });

  if (SECURE_MODE) {
    res.setHeader('Set-Cookie', `tugasku_sid=${sid}; Path=/; HttpOnly; SameSite=Lax`);
  } else {
    // Sengaja rentan A07: tanpa HttpOnly dan tanpa SameSite
    res.setHeader('Set-Cookie', `tugasku_sid=${sid}; Path=/`);
  }

  return res.json({
    success: true,
    user: { id: user.id, name: user.name, email: user.email, role: user.role, nim: user.nim },
  });
});

app.post('/api/auth/logout', (req, res) => {
  const cookies = parseCookies(req.headers.cookie);
  if (cookies.tugasku_sid) activeSessions.delete(cookies.tugasku_sid);
  res.setHeader('Set-Cookie', 'tugasku_sid=; Path=/; Max-Age=0');
  res.json({ success: true });
});

app.get('/api/auth/me', (req, res) => {
  const user = getSessionUser(req);
  if (!user) return res.status(401).json({ success: false, message: 'Belum login.' });
  return res.json({ success: true, user });
});

// === OWASP A01: Unauthenticated Forced Browsing (/api/admin/users & /api/profile) ===
app.get('/api/admin/users', (req, res) => {
  const user = getSessionUser(req);
  if (SECURE_MODE && (!user || user.role !== 'ADMIN')) {
    return res.status(401).json({ success: false, message: 'Akses ditolak: perlu login Admin.' });
  }
  // Mode rentan: tetap kembalikan data privat tanpa login!
  return res.json({
    success: true,
    privateRecords: true,
    users: DEMO_USERS.map(({ id, name, email, role, nim }) => ({ id, name, email, role, nim })),
  });
});

app.get('/api/profile', (req, res) => {
  const user = getSessionUser(req);
  if (SECURE_MODE && !user) {
    return res.status(401).json({ success: false, message: 'Akses ditolak: silakan login.' });
  }
  return res.json({
    success: true,
    profile: user || {
      id: 1,
      name: 'Budi Santoso',
      email: 'budi@kampus.ac.id',
      nim: '230102001',
      phone: '0812-3456-7890',
    },
  });
});

// === OWASP A03: Error-Based SQL Injection (/api/products/search) ===
app.get('/api/products/search', (req, res) => {
  const q = String(req.query.q || '');

  if (!SECURE_MODE && (q.includes("'") || q.includes('--') || /\$gt/i.test(q))) {
    return res.status(500).json({
      success: false,
      error: `SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax near '${q}' at line 1`,
    });
  }

  const filtered = tasks.filter(
    (t) =>
      t.title.toLowerCase().includes(q.toLowerCase()) ||
      t.course.toLowerCase().includes(q.toLowerCase())
  );
  return res.json({ success: true, query: q, results: filtered });
});

// === Tasks & Comments (Post-Auth Dashboard + XSS surface) ===
app.get('/api/tasks', (_req, res) => {
  res.json({ success: true, tasks });
});

app.post('/api/tasks', (req, res) => {
  const title = String(req.body?.title || '').trim();
  const course = String(req.body?.course || 'Umum').trim();
  if (!title) return res.status(400).json({ success: false, message: 'Judul tugas wajib diisi.' });
  const item = { id: Date.now(), title, course, status: 'Proses' };
  tasks = [item, ...tasks];
  return res.status(201).json({ success: true, task: item });
});

app.delete('/api/tasks/:id', (req, res) => {
  const id = Number(req.params.id);
  tasks = tasks.filter((t) => t.id !== id);
  res.json({ success: true, deletedId: id });
});

app.get('/api/comments', (_req, res) => {
  res.json({ success: true, comments });
});

app.post('/api/comments', (req, res) => {
  const author = String(req.body?.author || 'Anonim').trim();
  const text = String(req.body?.text || '').trim();
  if (!text) return res.status(400).json({ success: false, message: 'Komentar wajib diisi.' });
  const item = { id: Date.now(), author, text };
  comments.unshift(item);
  return res.status(201).json({ success: true, comment: item });
});

app.listen(PORT, HOST, () => {
  console.log(
    `[TugasKu Test App BE] Berjalan di http://${HOST}:${PORT} (mode: ${
      SECURE_MODE ? 'SECURE / AFTER' : 'VULNERABLE / BEFORE'
    })`
  );
});
