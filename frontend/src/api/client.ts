/* Typed API client with token management, refresh and error normalization. */

const TOKEN_KEY = 'sentinelx_token';
const REFRESH_KEY = 'sentinelx_refresh';
const USER_KEY = 'sentinelx_user';

export interface ApiError {
  status: number;
  detail: string;
}

export class ApiRequestError extends Error implements ApiError {
  status: number;
  detail: string;
  constructor(status: number, detail: string) {
    super(detail);
    this.status = status;
    this.detail = detail;
  }
}

export function getToken(): string | null { return localStorage.getItem(TOKEN_KEY); }
export function getRefreshToken(): string | null { return localStorage.getItem(REFRESH_KEY); }
export function getStoredUser(): any | null {
  const raw = localStorage.getItem(USER_KEY);
  try { return raw ? JSON.parse(raw) : null; } catch { return null; }
}

export function storeAuth(access: string, refresh: string, user: any) {
  localStorage.setItem(TOKEN_KEY, access);
  localStorage.setItem(REFRESH_KEY, refresh);
  localStorage.setItem(USER_KEY, JSON.stringify(user));
}

export function clearAuth() {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(REFRESH_KEY);
  localStorage.removeItem(USER_KEY);
}

function detailOf(data: any): string {
  if (typeof data?.detail === 'string') return data.detail;
  if (Array.isArray(data?.detail)) {
    const d = data.detail[0];
    return d ? `${(d.loc ?? []).join('.')}: ${d.msg}` : 'Validation error';
  }
  return data?.message ?? 'Request failed';
}

async function tryRefresh(): Promise<boolean> {
  const refresh = getRefreshToken();
  if (!refresh) return false;
  const res = await fetch('/api/auth/refresh', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ refresh_token: refresh }),
  });
  if (!res.ok) return false;
  const data = await res.json();
  storeAuth(data.access_token, data.refresh_token, data.user);
  return true;
}

export async function api<T = any>(
  path: string,
  options: RequestInit = {},
  retry = true,
): Promise<T> {
  const token = getToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string> ?? {}),
  };
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(path.startsWith('/api') ? path : `/api${path}`, {
    ...options,
    headers,
  });

  if (res.status === 401 && retry && getRefreshToken()) {
    const ok = await tryRefresh();
    if (ok) return api<T>(path, options, false);
    clearAuth();
  }

  if (res.status === 204) return undefined as T;

  const isJson = res.headers.get('content-type')?.includes('application/json');
  const data = isJson ? await res.json().catch(() => null) : await res.text();

  if (!res.ok) {
    throw new ApiRequestError(res.status, isJson ? detailOf(data) : `HTTP ${res.status}`);
  }
  return data as T;
}

/** Download a file from an authenticated endpoint as a Blob. */
export async function apiDownload(path: string): Promise<Blob> {
  const token = getToken();
  const res = await fetch(path, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!res.ok) {
    const data = await res.json().catch(() => null);
    throw new ApiRequestError(res.status, detailOf(data));
  }
  return res.blob();
}

export const qs = (params: Record<string, any>): string => {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '' && v !== 'all') search.set(k, String(v));
  });
  const s = search.toString();
  return s ? `?${s}` : '';
};
