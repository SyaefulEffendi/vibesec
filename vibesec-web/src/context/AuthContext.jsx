import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { apiClient } from '../services/apiClient';

const AuthContext = createContext(null);

function purgeLegacyLocalToken() {
  try {
    localStorage.removeItem('vibesec_token');
  } catch {
    // Abaikan jika storage dibatasi
  }
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [quota, setQuota] = useState(null);
  const [activeScanSession, setActiveScanSession] = useState(null);
  const [loading, setLoading] = useState(true);

  const clearSession = useCallback(() => {
    purgeLegacyLocalToken();
    setUser(null);
    setQuota(null);
    setActiveScanSession(null);
  }, []);

  const setAuthSession = useCallback(({ user: nextUser, quota: nextQuota, activeScanSession: nextScan }) => {
    purgeLegacyLocalToken();
    if (nextUser) setUser(nextUser);
    if (nextQuota !== undefined) setQuota(nextQuota);
    if (nextScan !== undefined) setActiveScanSession(nextScan);
  }, []);

  const refreshMe = useCallback(async () => {
    purgeLegacyLocalToken();
    try {
      const { data } = await apiClient.get('/auth/me');
      if (data?.success && data?.data?.user) {
        setUser(data.data.user);
        setQuota(data.data.quota ?? null);
        setActiveScanSession(data.data.activeScanSession ?? null);
        return data.data;
      }
      clearSession();
      return null;
    } catch {
      clearSession();
      return null;
    } finally {
      setLoading(false);
    }
  }, [clearSession]);

  useEffect(() => {
    refreshMe();
  }, [refreshMe]);

  const login = useCallback(
    async ({ email, password, rememberMe = true }) => {
      const { data } = await apiClient.post('/auth/login', {
        email,
        password,
        rememberMe,
      });
      if (data?.success && data?.data?.user) {
        setAuthSession({
          user: data.data.user,
          quota: data.data.quota,
          activeScanSession: data.data.activeScanSession ?? null,
        });
      }
      return data;
    },
    [setAuthSession]
  );

  const logout = useCallback(async () => {
    try {
      await apiClient.post('/auth/logout');
    } catch {
      // Tetap bersihkan state lokal meskipun jaringan terputus
    } finally {
      clearSession();
    }
  }, [clearSession]);

  return (
    <AuthContext.Provider
      value={{
        user,
        quota,
        activeScanSession,
        loading,
        isAuthenticated: Boolean(user),
        setAuthSession,
        refreshMe,
        login,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth harus digunakan di dalam AuthProvider.');
  }
  return ctx;
}
