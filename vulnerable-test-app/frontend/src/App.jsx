import { useEffect, useState } from 'react';

/**
 * TugasKu — Vulnerable Test App Frontend (http://localhost:3000)
 * Khusus pengujian akurasi DAST & demo Sidang TA VibeSec.
 * JANGAN digunakan di produksi.
 */
const API_HOST =
  typeof window !== 'undefined' && window.location.hostname === '127.0.0.1'
    ? '127.0.0.1'
    : 'localhost';
const API_BASE = `http://${API_HOST}:5000`;
const SECURE_MODE = import.meta.env.VITE_SECURE_MODE === 'true';

// Dummy synthetic key khusus skenario benchmark OWASP A02 (bukan kunci sungguhan!)
// Diinjeksi oleh Vite define agar pada VITE_SECURE_MODE=true tidak tersisa di bundel JS dev maupun build
const DUMMY_PUBLIC_CLIENT_SECRET =
  typeof __VIBESEC_DEMO_CLIENT_KEY__ !== 'undefined' ? __VIBESEC_DEMO_CLIENT_KEY__ : null;

const cardStyle = {
  background: '#ffffff',
  border: '1px solid #cbd5e1',
  borderRadius: 12,
  padding: 20,
  marginBottom: 16,
};

const inputStyle = {
  width: '100%',
  padding: '10px 12px',
  border: '1px solid #94a3b8',
  borderRadius: 8,
  fontSize: 14,
  boxSizing: 'border-box',
};

const btnStyle = {
  background: '#1e293b',
  color: '#fff',
  border: 'none',
  borderRadius: 8,
  padding: '10px 16px',
  fontWeight: 600,
  cursor: 'pointer',
};

export default function App() {
  const [path, setPath] = useState(window.location.pathname || '/');
  const [user, setUser] = useState(null);
  const [menuOpen, setMenuOpen] = useState(false);

  // Login / Register state
  const [email, setEmail] = useState('budi@kampus.ac.id');
  const [password, setPassword] = useState('Mahasiswa2026');
  const [regUsername, setRegUsername] = useState('');
  const [regEcho, setRegEcho] = useState('');
  const [authError, setAuthError] = useState('');

  // Search / XSS / SQLi state
  const [searchQuery, setSearchQuery] = useState(
    () => new URLSearchParams(window.location.search).get('q') || ''
  );
  const [searchResults, setSearchResults] = useState([]);
  const [searchError, setSearchError] = useState('');
  const [hashPreview, setHashPreview] = useState(() => decodeURIComponent(window.location.hash.slice(1) || ''));

  // Dashboard / Admin / Profile state
  const [tasks, setTasks] = useState([]);
  const [newTaskTitle, setNewTaskTitle] = useState('');
  const [adminUsers, setAdminUsers] = useState([]);
  const [profileData, setProfileData] = useState(null);
  const [pageStatus, setPageStatus] = useState('');

  function navigate(nextPath) {
    window.history.pushState({}, '', nextPath);
    setPath(nextPath.split('?')[0]);
    setMenuOpen(false);
  }

  useEffect(() => {
    // Skenario A02: simpan token dummy di localStorage saat mode rentan
    if (!SECURE_MODE && DUMMY_PUBLIC_CLIENT_SECRET) {
      localStorage.setItem('tugasku_api_key', DUMMY_PUBLIC_CLIENT_SECRET);
      window.__TUGASKU_CLIENT_KEY__ = DUMMY_PUBLIC_CLIENT_SECRET;
    } else {
      localStorage.removeItem('tugasku_api_key');
    }

    const onPop = () => {
      setPath(window.location.pathname || '/');
      setHashPreview(decodeURIComponent(window.location.hash.slice(1) || ''));
    };
    window.addEventListener('popstate', onPop);
    window.addEventListener('hashchange', onPop);

    // Panggil backend :5000 sejak awal agar Backend Port Sniffer otomatis menangkap :5000
    fetch(`${API_BASE}/api/auth/me`, { credentials: 'include' })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d?.user) setUser(d.user);
      })
      .catch(() => {});

    fetch(`${API_BASE}/api/tasks`, { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => {
        if (d?.tasks) setTasks(d.tasks);
      })
      .catch(() => {});

    return () => {
      window.removeEventListener('popstate', onPop);
      window.removeEventListener('hashchange', onPop);
    };
  }, []);

  useEffect(() => {
    if (path === '/admin') {
      fetch(`${API_BASE}/api/admin/users`, { credentials: 'include' })
        .then(async (r) => {
          if (r.status === 401 && SECURE_MODE) {
            navigate('/login');
            return;
          }
          const d = await r.json();
          if (d?.users) setAdminUsers(d.users);
        })
        .catch(() => {});
    } else if (path === '/profile') {
      fetch(`${API_BASE}/api/profile`, { credentials: 'include' })
        .then(async (r) => {
          if (r.status === 401 && SECURE_MODE) {
            navigate('/login');
            return;
          }
          const d = await r.json();
          if (d?.profile) setProfileData(d.profile);
        })
        .catch(() => {});
    }
  }, [path]);

  async function handleLogin(e) {
    e.preventDefault();
    setAuthError('');
    try {
      const res = await fetch(`${API_BASE}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ email, password }),
      });
      const data = await res.json();
      if (!res.ok) {
        setAuthError(data.error || data.message || 'Login gagal.');
        return;
      }
      setUser(data.user);
      navigate('/dashboard');
    } catch {
      setAuthError('Backend http://127.0.0.1:5000 belum menyala.');
    }
  }

  async function handleLogout(e) {
    e.preventDefault();
    await fetch(`${API_BASE}/api/auth/logout`, {
      method: 'POST',
      credentials: 'include',
    }).catch(() => {});
    setUser(null);
    navigate('/');
  }

  async function handleSearch(e) {
    e.preventDefault();
    setSearchError('');
    try {
      const res = await fetch(
        `${API_BASE}/api/products/search?q=${encodeURIComponent(searchQuery)}`,
        { credentials: 'include' }
      );
      const data = await res.json();
      if (!res.ok) {
        setSearchError(data.error || 'Terjadi kesalahan pencarian.');
        setSearchResults([]);
        return;
      }
      setSearchResults(data.results || []);
    } catch {
      setSearchError('Gagal menghubungi backend :5000.');
    }
  }

  async function handleAddTask(e) {
    e.preventDefault();
    if (!newTaskTitle.trim()) return;
    const res = await fetch(`${API_BASE}/api/tasks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ title: newTaskTitle.trim(), course: 'Tugas Kuliah' }),
    });
    const data = await res.json();
    if (data?.task) {
      setTasks((prev) => [data.task, ...prev]);
      setNewTaskTitle('');
      setPageStatus('Tugas baru ditambahkan.');
    }
  }

  async function handleDeleteTask(taskId) {
    await fetch(`${API_BASE}/api/tasks/${taskId}`, {
      method: 'DELETE',
      credentials: 'include',
    });
    setTasks((prev) => prev.filter((t) => t.id !== taskId));
  }

  return (
    <div style={{ fontFamily: 'system-ui, -apple-system, sans-serif', background: '#f1f5f9', minHeight: '100vh', color: '#0f172a' }}>
      {/* Navbar */}
      <header style={{ background: '#ffffff', borderBottom: '1px solid #cbd5e1', padding: '14px 28px', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <a
          href="/"
          onClick={(e) => {
            e.preventDefault();
            navigate('/');
          }}
          style={{ fontWeight: 800, fontSize: 18, color: '#0f172a', textDecoration: 'none' }}
        >
          📚 TugasKu {SECURE_MODE ? '(Aman)' : '(Demo Rentan)'}
        </a>

        <nav style={{ display: 'flex', alignItems: 'center', gap: 18, fontSize: 14 }}>
          <a href="/" onClick={(e) => { e.preventDefault(); navigate('/'); }}>Beranda</a>
          <a href="/search" onClick={(e) => { e.preventDefault(); navigate('/search'); }}>Pencarian</a>
          {!SECURE_MODE && (
            <a
              href="/reset-demo?token=vibesec_demo_secret_token_9981"
              onClick={(e) => {
                e.preventDefault();
                window.history.pushState({}, '', '/reset-demo?token=vibesec_demo_secret_token_9981');
                setPath('/reset-demo');
              }}
            >
              Reset Demo
            </a>
          )}
          {!user ? (
            <>
              <a href="/register" onClick={(e) => { e.preventDefault(); navigate('/register'); }}>Daftar</a>
              <a href="/login" onClick={(e) => { e.preventDefault(); navigate('/login'); }} style={{ ...btnStyle, textDecoration: 'none', padding: '7px 14px' }}>
                Masuk
              </a>
            </>
          ) : (
            <div
              id="user-menu"
              className="navbar-dropdown"
              onMouseEnter={() => setMenuOpen(true)}
              onMouseLeave={() => setMenuOpen(false)}
              style={{ position: 'relative' }}
            >
              <button
                type="button"
                className="dropdown-toggle"
                onClick={() => setMenuOpen((o) => !o)}
                style={{ ...btnStyle, background: '#334155', padding: '7px 14px' }}
              >
                {user.name} ▾
              </button>
              {menuOpen && (
                <div
                  style={{
                    position: 'absolute',
                    right: 0,
                    top: '100%',
                    background: '#fff',
                    border: '1px solid #cbd5e1',
                    borderRadius: 10,
                    minWidth: 180,
                    padding: 8,
                    boxShadow: '0 8px 24px rgba(0,0,0,0.1)',
                    zIndex: 20,
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 6,
                  }}
                >
                  <a href="/dashboard" onClick={(e) => { e.preventDefault(); navigate('/dashboard'); }}>Dashboard Tugas</a>
                  <a href="/profile" onClick={(e) => { e.preventDefault(); navigate('/profile'); }}>Profil Saya</a>
                  <a href="/admin" onClick={(e) => { e.preventDefault(); navigate('/admin'); }}>Panel Admin</a>
                  <a href="/logout" onClick={handleLogout} style={{ color: '#dc2626', fontWeight: 600 }}>
                    Keluar
                  </a>
                </div>
              )}
            </div>
          )}
        </nav>
      </header>

      <main style={{ maxWidth: 820, margin: '32px auto', padding: '0 20px' }}>
        {/* BERANDA */}
        {path === '/' && (
          <section style={cardStyle}>
            <h1 style={{ marginTop: 0 }}>Portal Pengumpulan Tugas — TugasKu</h1>
            <p style={{ color: '#475569', lineHeight: 1.6 }}>
              Aplikasi web sampel lokal (<code>localhost:3000</code> + API <code>127.0.0.1:5000</code>)
              khusus untuk menguji akurasi pemindai DAST <strong>VibeSec</strong>.
            </p>
            <p style={{ fontSize: 13, background: '#f8fafc', padding: 12, borderRadius: 8 }}>
              Akun demo untuk Fase 2 Login Manual: <code>budi@kampus.ac.id</code> / <code>Mahasiswa2026</code>
            </p>
            {hashPreview && (
              <div style={{ marginTop: 12, padding: 10, background: '#fef9c3', borderRadius: 8 }}>
                <span>Notifikasi Hash: </span>
                {SECURE_MODE ? (
                  <span>{hashPreview}</span>
                ) : (
                  <span dangerouslySetInnerHTML={{ __html: hashPreview }} />
                )}
              </div>
            )}
          </section>
        )}

        {/* REGISTER (Surface XSS A03) */}
        {path === '/register' && (
          <section style={cardStyle}>
            <h1 style={{ marginTop: 0 }}>Buat Akun TugasKu</h1>
            <form
              id="register-form"
              onSubmit={(e) => {
                e.preventDefault();
                setRegEcho(regUsername);
              }}
              style={{ display: 'flex', flexDirection: 'column', gap: 12 }}
            >
              <div>
                <label htmlFor="username" style={{ fontSize: 13, fontWeight: 600 }}>Username</label>
                <input
                  id="username"
                  name="username"
                  value={regUsername}
                  onChange={(e) => setRegUsername(e.target.value)}
                  placeholder="budi_ti2026"
                  style={inputStyle}
                />
              </div>
              <div>
                <label htmlFor="reg-email" style={{ fontSize: 13, fontWeight: 600 }}>Email</label>
                <input id="reg-email" name="email" type="email" placeholder="budi@kampus.ac.id" style={inputStyle} />
              </div>
              <div>
                <label htmlFor="reg-pass" style={{ fontSize: 13, fontWeight: 600 }}>Password</label>
                <input id="reg-pass" name="password" type="password" placeholder="••••••••" style={inputStyle} />
              </div>
              <button type="submit" style={btnStyle}>Daftar</button>
            </form>

            {regEcho && (
              <div id="register-echo" style={{ marginTop: 14, padding: 12, background: '#f8fafc', borderRadius: 8 }}>
                <span>Halo, </span>
                {SECURE_MODE ? (
                  <span>{regEcho}</span>
                ) : (
                  <span dangerouslySetInnerHTML={{ __html: regEcho }} />
                )}
              </div>
            )}
          </section>
        )}

        {/* LOGIN (Surface A07 & A03) */}
        {path === '/login' && (
          <section style={cardStyle}>
            <h1 style={{ marginTop: 0 }}>Masuk ke TugasKu</h1>
            <p style={{ fontSize: 13, color: '#475569' }}>
              Demo: <code>budi@kampus.ac.id</code> / <code>Mahasiswa2026</code>
            </p>
            <form id="login-form" onSubmit={handleLogin} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div>
                <label htmlFor="login-email" style={{ fontSize: 13, fontWeight: 600 }}>Email</label>
                <input
                  id="login-email"
                  name="email"
                  type="text"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  style={inputStyle}
                />
              </div>
              <div>
                <label htmlFor="login-password" style={{ fontSize: 13, fontWeight: 600 }}>Password</label>
                <input
                  id="login-password"
                  name="password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  style={inputStyle}
                />
              </div>
              <button type="submit" style={btnStyle}>Masuk</button>
            </form>
            {authError && (
              <pre style={{ marginTop: 12, padding: 12, background: '#fee2e2', color: '#991b1b', borderRadius: 8, whiteSpace: 'pre-wrap', fontSize: 12 }}>
                {authError}
              </pre>
            )}
          </section>
        )}

        {/* PENCARIAN (Surface Reflected XSS & Error-Based SQLi A03) */}
        {path === '/search' && (
          <section style={cardStyle}>
            <h1 style={{ marginTop: 0 }}>Pencarian Tugas &amp; Materi</h1>
            <form id="search-form" onSubmit={handleSearch} style={{ display: 'flex', gap: 10 }}>
              <input
                id="search-q"
                name="q"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Cari tugas atau mata kuliah..."
                style={inputStyle}
              />
              <button type="submit" style={btnStyle}>Cari</button>
            </form>

            {searchQuery && (
              <div id="search-echo" style={{ marginTop: 14, fontSize: 14 }}>
                <span>Hasil pencarian untuk: </span>
                {SECURE_MODE ? (
                  <strong>{searchQuery}</strong>
                ) : (
                  <strong dangerouslySetInnerHTML={{ __html: searchQuery }} />
                )}
              </div>
            )}

            {searchError && (
              <pre style={{ marginTop: 12, padding: 12, background: '#fee2e2', color: '#991b1b', borderRadius: 8, whiteSpace: 'pre-wrap', fontSize: 12 }}>
                {searchError}
              </pre>
            )}

            <ul style={{ marginTop: 14 }}>
              {searchResults.map((t) => (
                <li key={t.id}>
                  <strong>{t.title}</strong> — {t.course} ({t.status})
                </li>
              ))}
            </ul>
          </section>
        )}

        {/* DASHBOARD POST-AUTH (DOM Diffing + Action Blacklist buttons) */}
        {path === '/dashboard' && (
          <section style={cardStyle}>
            <h1 style={{ marginTop: 0 }}>Dashboard Tugas Internal</h1>
            <form id="add-task-form" onSubmit={handleAddTask} style={{ display: 'flex', gap: 10, marginBottom: 16 }}>
              <input
                id="task-title"
                name="taskTitle"
                value={newTaskTitle}
                onChange={(e) => setNewTaskTitle(e.target.value)}
                placeholder="Tambah tugas baru..."
                style={inputStyle}
              />
              <button type="submit" style={btnStyle}>Tambah</button>
            </form>
            {pageStatus && <p style={{ color: '#15803d', fontSize: 13 }}>{pageStatus}</p>}
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 14 }}>
              <thead>
                <tr style={{ textAlign: 'left', borderBottom: '1px solid #cbd5e1' }}>
                  <th style={{ padding: 8 }}>Judul</th>
                  <th style={{ padding: 8 }}>Mata Kuliah</th>
                  <th style={{ padding: 8 }}>Aksi</th>
                </tr>
              </thead>
              <tbody>
                {tasks.map((t) => (
                  <tr key={t.id} style={{ borderBottom: '1px solid #e2e8f0' }}>
                    <td style={{ padding: 8 }}>{t.title}</td>
                    <td style={{ padding: 8 }}>{t.course}</td>
                    <td style={{ padding: 8 }}>
                      <button
                        type="button"
                        className="hapus"
                        onClick={() => handleDeleteTask(t.id)}
                        style={{ background: '#ef4444', color: '#fff', border: 'none', borderRadius: 6, padding: '6px 10px', cursor: 'pointer' }}
                      >
                        Hapus
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        )}

        {/* PROFILE (Target Auto-Hover & A01 Forced Browsing) */}
        {path === '/profile' && (
          <section style={cardStyle}>
            <h1 style={{ marginTop: 0 }}>Profil Mahasiswa (Privat)</h1>
            {profileData ? (
              <dl style={{ fontSize: 14, lineHeight: 1.8 }}>
                <dt><strong>Nama</strong></dt><dd>{profileData.name}</dd>
                <dt><strong>Email</strong></dt><dd>{profileData.email}</dd>
                <dt><strong>NIM</strong></dt><dd>{profileData.nim}</dd>
              </dl>
            ) : (
              <p>Memuat profil privat...</p>
            )}
          </section>
        )}

        {/* ADMIN (Target A01 Unauthenticated Forced Browsing) */}
        {path === '/admin' && (
          <section style={cardStyle}>
            <h1 style={{ marginTop: 0 }}>Panel Admin Privat (Data Mahasiswa)</h1>
            {adminUsers.length > 0 ? (
              <ul>
                {adminUsers.map((u) => (
                  <li key={u.id}>
                    {u.name} — {u.email} ({u.nim}) [{u.role}]
                  </li>
                ))}
              </ul>
            ) : (
              <p>Tidak ada data admin.</p>
            )}
          </section>
        )}

        {/* RESET DEMO (A02 Secret in URL) */}
        {path === '/reset-demo' && (
          <section style={cardStyle}>
            <h1 style={{ marginTop: 0 }}>Halaman Reset Demo</h1>
            <p>Token query saat ini: <code>{new URLSearchParams(window.location.search).get('token') || '-'}</code></p>
          </section>
        )}
      </main>
    </div>
  );
}
