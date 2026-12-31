import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Shield } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Button, Input } from '../components/ui/primitives';
import { ApiRequestError } from '../api/client';

export default function Register() {
  const { register } = useAuth();
  const { toast } = useToast();
  const navigate = useNavigate();
  const [form, setForm] = useState({ name: '', email: '', password: '', confirm: '' });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement>) => {
    setForm({ ...form, [k]: e.target.value });
    setErrors({ ...errors, [k]: '' });
  };

  const validate = (): boolean => {
    const errs: Record<string, string> = {};
    if (form.name.trim().length < 2) errs.name = 'Enter your full name';
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(form.email)) errs.email = 'Enter a valid email address';
    if (form.password.length < 8) errs.password = 'Minimum 8 characters';
    else if (!/[A-Z]/.test(form.password) || !/[a-z]/.test(form.password) || !/\d/.test(form.password)) {
      errs.password = 'Needs uppercase, lowercase and a digit';
    }
    if (form.confirm !== form.password) errs.confirm = 'Passwords do not match';
    setErrors(errs);
    return Object.keys(errs).length === 0;
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!validate()) return;
    setBusy(true);
    try {
      await register(form.name.trim(), form.email.trim(), form.password, form.confirm);
      toast('success', 'Account created', 'You can now sign in with your credentials (viewer role by default).');
      navigate('/login');
    } catch (err) {
      if (err instanceof ApiRequestError) {
        if (err.status === 409) setErrors({ email: err.detail });
        else toast('error', 'Registration failed', err.detail);
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="soc-grid-bg flex min-h-screen items-center justify-center bg-bg px-4 py-10">
      <div className="w-full max-w-md">
        <div className="mb-6 flex flex-col items-center gap-3 text-center">
          <div className="flex h-14 w-14 items-center justify-center rounded-xl border border-accent/40 bg-accent/10 shadow-glow">
            <Shield size={26} className="text-accent" />
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-txt-primary">
            Sentinel<span className="text-accent text-glow">X</span>
          </h1>
        </div>

        <div className="surface-card p-7">
          <h2 className="text-sm font-semibold text-txt-primary">Request platform access</h2>
          <p className="mt-0.5 text-xs text-txt-secondary">
            New accounts start with the read-only <span className="text-accent">viewer</span> role — an
            administrator grants operational roles after onboarding.
          </p>

          <form onSubmit={submit} className="mt-6 space-y-4">
            <Input label="Full name" required value={form.name} onChange={set('name')} error={errors.name}
              placeholder="Alex Security" />
            <Input label="Email" type="email" required value={form.email} onChange={set('email')}
              error={errors.email} placeholder="you@sentinelx.io" mono />
            <Input label="Password" type="password" required value={form.password} onChange={set('password')}
              error={errors.password} placeholder="••••••••••" />
            <Input label="Confirm password" type="password" required value={form.confirm} onChange={set('confirm')}
              error={errors.confirm} placeholder="••••••••••" />
            <Button type="submit" loading={busy} className="w-full">Create Account</Button>
          </form>

          <p className="mt-5 border-t border-border/60 pt-4 text-center text-xs text-txt-secondary">
            Already registered? <Link to="/login" className="font-medium text-accent hover:underline">Sign in</Link>
          </p>
        </div>
      </div>
    </div>
  );
}
