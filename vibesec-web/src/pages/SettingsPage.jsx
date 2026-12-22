import { useState } from 'react';
import { Check, KeyRound, LogOut, ShieldAlert, Terminal, User } from 'lucide-react';
import { AppShell } from '../components/layout/AppShell';
import {
  PasswordInput,
  PasswordStrengthChecklist,
} from '../components/auth/PasswordStrengthField';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { useAuth } from '../context/AuthContext';
import { apiClient } from '../services/apiClient';

/**
 * Sesi 27 — Pengaturan Akun & Keamanan Sesi
 * Mendukung update nama profil, ganti password (dengan validasi kekuatan & token_version),
 * pencabutan seluruh sesi perangkat lain, dan ringkasan konfigurasi Local Agent.
 */
export default function SettingsPage() {
  const { user, quota, setAuthSession, refreshMe, logout } = useAuth();

  const [fullName, setFullName] = useState(user?.fullName || '');
  const [savingProfile, setSavingProfile] = useState(false);
  const [profileMsg, setProfileMsg] = useState('');
  const [profileErr, setProfileErr] = useState('');

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [revokeOthersOnChange, setRevokeOthersOnChange] = useState(true);
  const [savingPass, setSavingPass] = useState(false);
  const [passMsg, setPassMsg] = useState('');
  const [passErr, setPassErr] = useState('');

  const [revoking, setRevoking] = useState(false);
  const [revokeMsg, setRevokeMsg] = useState('');

  async function handleSaveProfile(e) {
    e.preventDefault();
    setSavingProfile(true);
    setProfileMsg('');
    setProfileErr('');
    try {
      const { data } = await apiClient.patch('/auth/profile', { fullName });
      await refreshMe();
      setProfileMsg(data?.message || 'Profil berhasil disimpan.');
    } catch (err) {
      setProfileErr(err?.response?.data?.message || 'Gagal memperbarui profil.');
    } finally {
      setSavingProfile(false);
    }
  }

  async function handleChangePassword(e) {
    e.preventDefault();
    setSavingPass(true);
    setPassMsg('');
    setPassErr('');
    try {
      const { data } = await apiClient.post('/auth/change-password', {
        currentPassword,
        newPassword,
        confirmPassword,
        revokeOtherSessions: revokeOthersOnChange,
      });
      if (data?.data?.token) {
        setAuthSession({ token: data.data.token, user: data.data.user });
      }
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setPassMsg(data?.message || 'Password berhasil diperbarui.');
    } catch (err) {
      setPassErr(err?.response?.data?.message || 'Gagal mengganti password.');
    } finally {
      setSavingPass(false);
    }
  }

  async function handleRevokeOtherSessions() {
    setRevoking(true);
    setRevokeMsg('');
    try {
      const { data } = await apiClient.post('/auth/revoke-sessions');
      if (data?.data?.token) {
        setAuthSession({ token: data.data.token, user: data.data.user });
      }
      setRevokeMsg(
        data?.message || 'Seluruh sesi login pada perangkat lain telah dicabut.'
      );
    } finally {
      setRevoking(false);
    }
  }

  return (
    <AppShell>
      <div className="space-y-6">
        <header>
          <h1 className="text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#191A23] sm:text-[32px]">
            Pengaturan Akun &amp; Keamanan Sesi
          </h1>
          <p className="mt-1 text-[13.5px] text-[#5C5E6B]">
            Kelola informasi profil, kata sandi, dan keamanan token sesi JWT perangkatmu.
          </p>
        </header>

        <div className="grid gap-6 xl:grid-cols-12">
          {/* Left Column: Profile + Change Password */}
          <div className="space-y-6 xl:col-span-7">
            {/* Profil Akun */}
            <Card className="p-6">
              <div className="flex items-center gap-2.5">
                <User className="h-5 w-5 text-[#191A23]" aria-hidden="true" />
                <h2 className="text-[18px] font-bold text-[#191A23]">Informasi Akun</h2>
              </div>

              <form onSubmit={handleSaveProfile} className="mt-4 space-y-4">
                <div>
                  <label
                    htmlFor="settings-fullname"
                    className="block text-[13px] font-semibold text-[#191A23]"
                  >
                    Nama lengkap
                  </label>
                  <input
                    id="settings-fullname"
                    type="text"
                    required
                    minLength={2}
                    maxLength={100}
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    className="mt-1.5 w-full rounded-[12px] border-2 border-[#191A23] bg-white px-4 py-2.5 text-[14px] text-[#191A23]"
                  />
                </div>

                <div className="grid gap-4 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor="settings-email"
                      className="block text-[13px] font-semibold text-[#191A23]"
                    >
                      Email terdaftar
                    </label>
                    <input
                      id="settings-email"
                      type="email"
                      readOnly
                      value={user?.email || ''}
                      className="mt-1.5 w-full rounded-[12px] border-[1.5px] border-[#D9DAE0] bg-[#F6F6F8] px-4 py-2.5 font-mono text-[13px] text-[#5C5E6B]"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="settings-role"
                      className="block text-[13px] font-semibold text-[#191A23]"
                    >
                      Peran &amp; kuota harian
                    </label>
                    <input
                      id="settings-role"
                      type="text"
                      readOnly
                      value={
                        quota?.unlimited
                          ? `${user?.role || 'ADMIN'} · Unlimited`
                          : `${user?.role || 'USER'} · ${quota?.remaining ?? 5}/${quota?.limit ?? 5} sisa (reset 00:00 WIB)`
                      }
                      className="mt-1.5 w-full rounded-[12px] border-[1.5px] border-[#D9DAE0] bg-[#F6F6F8] px-4 py-2.5 font-mono text-[12.5px] text-[#5C5E6B]"
                    />
                  </div>
                </div>

                {profileErr && (
                  <p className="rounded-[10px] border border-[#FE6B6B] bg-[#FFF5F5] px-3.5 py-2 text-[12.5px] font-medium text-[#191A23]">
                    {profileErr}
                  </p>
                )}
                {profileMsg && (
                  <p className="flex items-center gap-2 rounded-[10px] border border-[#191A23] bg-[#B9FF66]/40 px-3.5 py-2 text-[12.5px] font-semibold text-[#191A23]">
                    <Check className="h-4 w-4" aria-hidden="true" />
                    <span>{profileMsg}</span>
                  </p>
                )}

                <Button type="submit" variant="primary" size="sm" disabled={savingProfile}>
                  <span>{savingProfile ? 'Menyimpan...' : 'Simpan Perubahan Profil'}</span>
                </Button>
              </form>
            </Card>

            {/* Ubah Password */}
            <Card className="p-6">
              <div className="flex items-center gap-2.5">
                <KeyRound className="h-5 w-5 text-[#191A23]" aria-hidden="true" />
                <h2 className="text-[18px] font-bold text-[#191A23]">Ubah Password</h2>
              </div>

              <form onSubmit={handleChangePassword} className="mt-4 space-y-4">
                <PasswordInput
                  id="settings-current-pass"
                  name="currentPassword"
                  label="Password saat ini"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  autoComplete="current-password"
                />

                <PasswordInput
                  id="settings-new-pass"
                  name="newPassword"
                  label="Password baru"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  autoComplete="new-password"
                />

                <PasswordStrengthChecklist password={newPassword} mode="reset" />

                <PasswordInput
                  id="settings-confirm-pass"
                  name="confirmPassword"
                  label="Ulangi password baru"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  autoComplete="new-password"
                />

                <label className="flex items-start gap-2.5 text-[13px] text-[#191A23] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={revokeOthersOnChange}
                    onChange={(e) => setRevokeOthersOnChange(e.target.checked)}
                    className="mt-0.5 h-4 w-4 accent-[#191A23]"
                  />
                  <span>
                    Cabut otomatis semua sesi login di perangkat lain (menaikkan{' '}
                    <code className="font-mono text-[11.5px]">token_version</code>)
                  </span>
                </label>

                {passErr && (
                  <p className="rounded-[10px] border border-[#FE6B6B] bg-[#FFF5F5] px-3.5 py-2 text-[12.5px] font-medium text-[#191A23]">
                    {passErr}
                  </p>
                )}
                {passMsg && (
                  <p className="flex items-center gap-2 rounded-[10px] border border-[#191A23] bg-[#B9FF66]/40 px-3.5 py-2 text-[12.5px] font-semibold text-[#191A23]">
                    <Check className="h-4 w-4" aria-hidden="true" />
                    <span>{passMsg}</span>
                  </p>
                )}

                <Button type="submit" variant="primary" size="sm" disabled={savingPass}>
                  <span>{savingPass ? 'Memproses...' : 'Perbarui Password'}</span>
                </Button>
              </form>
            </Card>
          </div>

          {/* Right Column: Session Revocation + Local Agent Info */}
          <div className="space-y-6 xl:col-span-5">
            <Card className="space-y-4 p-6">
              <div className="flex items-center gap-2.5">
                <ShieldAlert className="h-5 w-5 text-[#191A23]" aria-hidden="true" />
                <h2 className="text-[18px] font-bold text-[#191A23]">Keamanan Sesi JWT</h2>
              </div>
              <p className="text-[13px] leading-relaxed text-[#5C5E6B]">
                Jika kamu pernah login di komputer laboratorium atau perangkat lain, kamu bisa
                mencabut seluruh token JWT lama sekaligus. Perangkat ini akan tetap masuk.
              </p>

              {revokeMsg && (
                <p className="rounded-[10px] border border-[#191A23] bg-[#B9FF66]/40 px-3.5 py-2 text-[12.5px] font-semibold text-[#191A23]">
                  {revokeMsg}
                </p>
              )}

              <div className="flex flex-wrap gap-3">
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  disabled={revoking}
                  onClick={handleRevokeOtherSessions}
                >
                  <span>{revoking ? 'Mencabut...' : 'Cabut Sesi Perangkat Lain'}</span>
                </Button>
                <button
                  type="button"
                  onClick={logout}
                  className="inline-flex items-center gap-2 rounded-[12px] border-2 border-[#191A23] bg-[#191A23] px-4 py-2.5 text-[13px] font-semibold text-white hover:brightness-110 cursor-pointer"
                >
                  <LogOut className="h-4 w-4 text-[#FE6B6B]" aria-hidden="true" />
                  <span>Keluar Akun</span>
                </button>
              </div>
            </Card>

            <Card variant="dark" shadow="none" className="space-y-3.5 p-6">
              <div className="flex items-center gap-2 text-[#B9FF66]">
                <Terminal className="h-4 w-4" aria-hidden="true" />
                <h2 className="text-[15px] font-bold">Konfigurasi Local Agent</h2>
              </div>
              <p className="text-[12.5px] leading-relaxed text-[#D9DAE0]">
                VibeSec menerapkan <strong>Origin Guard ketat</strong> — pemindaian hanya diizinkan
                terhadap <code className="font-mono text-[#B9FF66]">localhost</code> atau{' '}
                <code className="font-mono text-[#B9FF66]">127.0.0.1</code> pada laptopmu sendiri.
              </p>
              <div className="space-y-2 rounded-[12px] bg-[#2A2B36] p-3.5 font-mono text-[11.5px] text-white">
                <p className="text-[#9A9CA8]"># Mode monorepo lokal:</p>
                <p className="text-[#B9FF66]">npm run agent -- --token VS-XXXX-XXXX</p>
                <p className="pt-1 text-[#9A9CA8]"># Mode terpublikasi / VPS:</p>
                <p className="text-[#B9FF66]">
                  npx vibesec-agent --token VS-XXXX-XXXX --server https://vibesec.tifpsdku.com
                </p>
              </div>
            </Card>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
