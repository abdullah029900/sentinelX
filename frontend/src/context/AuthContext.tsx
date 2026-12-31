import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { api, clearAuth, getStoredUser, getToken, storeAuth } from '../api/client';
import type { Role, User } from '../api/types';

interface AuthCtx {
  user: User | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<User>;
  register: (name: string, email: string, password: string, confirm: string) => Promise<void>;
  logout: () => Promise<void>;
  can: (action: string) => boolean;
}

const AuthContext = createContext<AuthCtx | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const stored = getStoredUser();
    if (stored && getToken()) {
      api<User>('/auth/me')
        .then(setUser)
        .catch(() => { clearAuth(); setUser(null); })
        .finally(() => setLoading(false));
    } else {
      setLoading(false);
    }
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const data = await api<{ access_token: string; refresh_token: string; user: User }>(
      '/auth/login', { method: 'POST', body: JSON.stringify({ email, password }) });
    storeAuth(data.access_token, data.refresh_token, data.user);
    setUser(data.user);
    return data.user;
  }, []);

  const register = useCallback(async (name: string, email: string, password: string, confirm: string) => {
    await api('/auth/register', {
      method: 'POST',
      body: JSON.stringify({ name, email, password, confirm_password: confirm }),
    });
  }, []);

  const logout = useCallback(async () => {
    try { await api('/auth/logout', { method: 'POST' }); } catch { /* best effort */ }
    clearAuth();
    setUser(null);
  }, []);

  /** Coarse-grained capability checks aligned with backend RBAC. */
  const can = useCallback((action: string): boolean => {
    if (!user) return false;
    const role = user.role;
    const matrix: Record<string, Role[]> = {
      'read: all': ['administrator', 'soc_analyst', 'security_engineer', 'viewer'],
      'ingest: logs': ['administrator', 'soc_analyst', 'security_engineer'],
      'manage: incidents': ['administrator', 'soc_analyst', 'security_engineer'],
      'manage: alerts': ['administrator', 'soc_analyst', 'security_engineer'],
      'intel: lookup': ['administrator', 'soc_analyst', 'security_engineer'],
      'redteam: scan': ['administrator', 'security_engineer'],
      'automation: run': ['administrator', 'soc_analyst', 'security_engineer'],
      'automation: config': ['administrator', 'security_engineer'],
      'fim: manage': ['administrator', 'security_engineer'],
      'reports: generate': ['administrator', 'soc_analyst', 'security_engineer'],
      'admin: settings': ['administrator'],
      'admin: users': ['administrator'],
      'admin: audit': ['administrator'],
    };
    return (matrix[action] ?? []).includes(role);
  }, [user]);

  return (
    <AuthContext.Provider value={{ user, loading, login, register, logout, can }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthCtx {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
