import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { Shield } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Button, Input } from '../components/ui/primitives';
import { ApiRequestError } from '../api/client';

export default function Login() {
  const { login } = useAuth();
  const { toast } = useToast();
  const navigate = useNavigate();
  const location = useLocation();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [remember, setRemember] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const user = await login(email.trim(), password);
      toast('success', `Welcome back, ${user.name.split(' ')[0]}`, `Signed in as ${user.role.replace('_', ' ')}`);
      navigate(location.state?.from ?? '/dashboard', { replace: true });
    } catch (err) {
      setError(err instanceof ApiRequestError ? err.detail : 'Sign-in failed — is the backend running?');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="soc-grid-bg flex min-h-screen items-center justify-center bg-bg px-4 py-10">
      <div className="radial-fade pointer-events-none absolute inset-0" />
      <div className="relative w-full max-w-md">
        <div className="mb-6 flex flex-col items-center gap-3 text-center">
          <div className="relative flex h-14 w-14 items-center justify-center rounded-xl border border-accent/40 bg-accent/10 shadow-glow">
            <Shield size={26} className="text-accent" />
          </div>
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-txt-primary">
              Sentinel<span className="text-accent text-glow">X</span>
            </h1>
            <p className="mt-1 text-xs uppercase tracking-[0.24em] text-txt-muted">
              Unified Cybersecurity Intelligence
            </p>
          </div>
        </div>

        <div className="surface-card p-7">
          <h2 className="text-sm font-semibold text-txt-primary">Sign in to the Security Operations Center</h2>
          <p className="mt-0.5 text-xs text-txt-secondary">Authenticate with your analyst credentials.</p>

          <form onSubmit={submit} className="mt-6 space-y-4">
            <Input
              label="Email" type="email" required autoFocus autoComplete="email"
              placeholder="analyst@sentinelx.io" value={email}
              onChange={(e) => setEmail(e.target.value)} mono
            />
            <Input
              label="Password" type="password" required autoComplete="current-password"
              placeholder="••••••••••" value={password}
              onChange={(e) => setPassword(e.target.value)}
            />

            <div className="flex items-center justify-between">
              <label className="flex cursor-pointer items-center gap-2 text-xs text-txt-secondary">
                <input
                  type="checkbox" checked={remember}
                  onChange={(e) => setRemember(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-border bg-bg-secondary accent-[#00E5FF]"
                />
                Remember me
              </label>
              <button
                type="button"
                onClick={() => toast('info', 'Password recovery', 'Contact your SentinelX administrator to reset your credentials.')}
                className="text-xs text-accent hover:underline"
              >
                Forgot password?
              </button>
            </div>

            {error && (
              <div className="rounded-lg border border-critical/50 bg-critical/10 px-3 py-2 text-xs text-critical">{error}</div>
            )}

            <Button type="submit" loading={busy} className="w-full">Sign In</Button>
          </form>

          <p className="mt-5 border-t border-border/60 pt-4 text-center text-xs text-txt-secondary">
            New to the platform?{' '}
            <Link to="/register" className="font-medium text-accent hover:underline">Request access</Link>
          </p>
        </div>

        <p className="mt-5 text-center text-[11px] leading-relaxed text-txt-muted">
          Access is monitored and audited. Unauthorized access attempts are logged and reported.
        </p>
      </div>
    </div>
  );
}
