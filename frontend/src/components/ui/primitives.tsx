import { forwardRef, useEffect } from 'react';
import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes, TextareaHTMLAttributes } from 'react';
import { AlertTriangle, Inbox, Loader2, X } from 'lucide-react';

/* ------------------------------------------------------------------ Button */

type Variant = 'primary' | 'secondary' | 'danger' | 'ghost' | 'outline';

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: 'sm' | 'md';
  loading?: boolean;
  icon?: ReactNode;
}

const VARIANTS: Record<Variant, string> = {
  primary: 'bg-accent/10 border-accent/60 text-accent hover:bg-accent/20 hover:border-accent',
  secondary: 'bg-secondary/10 border-secondary/60 text-secondary hover:bg-secondary/20 hover:border-secondary',
  danger: 'bg-critical/10 border-critical/60 text-critical hover:bg-critical/20 hover:border-critical',
  ghost: 'bg-transparent border-transparent text-txt-secondary hover:bg-card-elevated hover:text-txt-primary',
  outline: 'bg-card border-border text-txt-primary hover:border-txt-muted',
};

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = 'primary', size = 'md', loading, icon, className = '', children, disabled, ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      disabled={disabled || loading}
      className={`inline-flex items-center justify-center gap-2 rounded-lg border font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45
        ${size === 'sm' ? 'px-2.5 py-1.5 text-xs' : 'px-4 py-2 text-sm'}
        ${VARIANTS[variant]} ${className}`}
      {...rest}
    >
      {loading ? <Loader2 size={15} className="animate-spin" /> : icon}
      {children}
    </button>
  );
});

/* ------------------------------------------------------------------ Input */

interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  label?: string;
  error?: string | null;
  mono?: boolean;
}

export const Input = forwardRef<HTMLInputElement, InputProps>(function Input(
  { label, error, mono, className = '', ...rest }, ref,
) {
  return (
    <label className="block">
      {label && <span className="mb-1.5 block text-xs font-medium text-txt-secondary">{label}</span>}
      <input
        ref={ref}
        className={`w-full rounded-lg border border-border bg-bg-secondary px-3 py-2 text-sm text-txt-primary placeholder:text-txt-muted outline-none transition-colors focus:border-accent/70 focus:ring-2 focus:ring-accent/20
        ${mono ? 'font-mono text-[13px]' : ''} ${error ? 'border-critical/70' : ''} ${className}`}
        {...rest}
      />
      {error && <span className="mt-1 block text-xs text-critical">{error}</span>}
    </label>
  );
});

/* ------------------------------------------------------------------ Select */

interface SelectProps extends SelectHTMLAttributes<HTMLSelectElement> {
  label?: string;
}

export const Select = forwardRef<HTMLSelectElement, SelectProps>(function Select(
  { label, className = '', children, ...rest }, ref,
) {
  return (
    <label className="block">
      {label && <span className="mb-1.5 block text-xs font-medium text-txt-secondary">{label}</span>}
      <select
        ref={ref}
        className={`w-full rounded-lg border border-border bg-bg-secondary px-3 py-2 text-sm text-txt-primary outline-none transition-colors focus:border-accent/70 ${className}`}
        {...rest}
      >
        {children}
      </select>
    </label>
  );
});

/* ------------------------------------------------------------------ Badge */

export function Badge({ tone = 'neutral', children }: { tone?: 'neutral' | 'accent' | 'green' | 'amber' | 'red' | 'blue'; children: ReactNode }) {
  const tones = {
    neutral: 'bg-card-elevated text-txt-secondary border-border',
    accent: 'bg-accent/10 text-accent border-accent/40',
    green: 'bg-secondary/10 text-secondary border-secondary/40',
    amber: 'bg-warning/10 text-warning border-warning/40',
    red: 'bg-critical/10 text-critical border-critical/40',
    blue: 'bg-[#3B82F6]/10 text-[#60A5FA] border-[#3B82F6]/40',
  };
  return (
    <span className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium ${tones[tone]}`}>
      {children}
    </span>
  );
}

export const SEVERITY_TONE: Record<string, 'red' | 'amber' | 'blue' | 'green' | 'neutral'> = {
  critical: 'red', high: 'red', medium: 'amber', low: 'blue', info: 'neutral',
};

export function SeverityBadge({ severity }: { severity: string }) {
  return <Badge tone={SEVERITY_TONE[severity] ?? 'neutral'}>{severity}</Badge>;
}

export function StatusDot({ status }: { status: string }) {
  const colors: Record<string, string> = {
    online: 'bg-secondary', healthy: 'bg-secondary', resolved: 'bg-secondary',
    success: 'bg-secondary', clean: 'bg-secondary', completed: 'bg-secondary',
    critical: 'bg-critical', offline: 'bg-critical', failed: 'bg-critical', error: 'bg-critical',
    malicious: 'bg-critical', open: 'bg-warning', warning: 'bg-warning', suspicious: 'bg-warning',
    investigating: 'bg-warning', degraded: 'bg-warning', new: 'bg-accent',
    contained: 'bg-accent', acknowledged: 'bg-accent', idle: 'bg-txt-muted',
    closed: 'bg-txt-muted', unknown: 'bg-txt-muted', running: 'bg-accent animate-pulse-dot',
    resolved_ish: 'bg-secondary',
  };
  return (
    <span className="inline-flex items-center gap-2">
      <span className={`h-1.5 w-1.5 rounded-full ${colors[status] ?? 'bg-txt-muted'}`} />
      <span className="text-xs capitalize text-txt-secondary">{status.replace('_', ' ')}</span>
    </span>
  );
}

/* ------------------------------------------------------------------ Card */

export function Card({ title, subtitle, actions, children, className = '' }: {
  title?: string; subtitle?: string; actions?: ReactNode; children: ReactNode; className?: string;
}) {
  return (
    <section className={`surface-card flex flex-col ${className}`}>
      {(title || actions) && (
        <header className="flex items-center justify-between gap-3 border-b border-border/60 px-5 py-3.5">
          <div>
            {title && <h3 className="text-sm font-semibold tracking-wide text-txt-primary">{title}</h3>}
            {subtitle && <p className="mt-0.5 text-xs text-txt-secondary">{subtitle}</p>}
          </div>
          {actions}
        </header>
      )}
      <div className="flex-1 p-5">{children}</div>
    </section>
  );
}

/* ------------------------------------------------------------------ PageHeader */

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-txt-primary">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-txt-secondary">{subtitle}</p>}
      </div>
      <div className="flex items-center gap-2.5">{actions}</div>
    </div>
  );
}

/* ------------------------------------------------------------------ StatCard */

export function StatCard({ label, value, sub, tone = 'neutral', icon }: {
  label: string; value: string | number; sub?: string;
  tone?: 'neutral' | 'accent' | 'green' | 'amber' | 'red'; icon?: ReactNode;
}) {
  const tones = {
    neutral: 'text-txt-primary',
    accent: 'text-accent',
    green: 'text-secondary',
    amber: 'text-warning',
    red: 'text-critical',
  };
  const bar = { neutral: 'bg-border', accent: 'bg-accent', green: 'bg-secondary', amber: 'bg-warning', red: 'bg-critical' };
  return (
    <div className="surface-card group relative overflow-hidden px-5 py-4 transition-transform hover:-translate-y-0.5">
      <span className={`absolute inset-y-0 left-0 w-[3px] ${bar[tone]}`} />
      <div className="flex items-start justify-between">
        <div>
          <p className="text-[11px] font-medium uppercase tracking-[0.14em] text-txt-secondary">{label}</p>
          <p className={`tabular mt-2 text-2xl font-semibold ${tones[tone]}`}>{value}</p>
          {sub && <p className="mt-1 text-xs text-txt-muted">{sub}</p>}
        </div>
        {icon && <div className="text-txt-muted transition-colors group-hover:text-txt-secondary">{icon}</div>}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ states */

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 py-14 text-txt-muted">
      <Loader2 className="animate-spin" size={22} />
      {label && <span className="text-xs">{label}</span>}
    </div>
  );
}

export function EmptyState({ title, message, action }: { title: string; message?: string; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-12 text-center">
      <div className="rounded-full border border-border bg-bg-secondary p-3 text-txt-muted">
        <Inbox size={20} />
      </div>
      <p className="text-sm font-medium text-txt-primary">{title}</p>
      {message && <p className="max-w-md text-xs leading-relaxed text-txt-secondary">{message}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function ErrorState({ message, retry }: { message: string; retry?: () => void }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 py-12 text-center">
      <div className="rounded-full border border-critical/40 bg-critical/10 p-3 text-critical">
        <AlertTriangle size={20} />
      </div>
      <p className="text-sm font-medium text-txt-primary">Something went wrong</p>
      <p className="max-w-md text-xs text-txt-secondary">{message}</p>
      {retry && (
        <Button variant="outline" size="sm" onClick={retry}>Retry</Button>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ Modal */

export function Modal({ open, onClose, title, children, wide }: {
  open: boolean; onClose: () => void; title: string; children: ReactNode; wide?: boolean;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="fixed inset-0 z-[90] flex items-center justify-center p-4">
      <div className="absolute inset-0 bg-bg/80 backdrop-blur-sm" onClick={onClose} />
      <div className={`animate-slide-in relative w-full ${wide ? 'max-w-3xl' : 'max-w-lg'} surface-card max-h-[86vh] overflow-hidden`}>
        <header className="flex items-center justify-between border-b border-border/60 px-5 py-3.5">
          <h3 className="text-sm font-semibold text-txt-primary">{title}</h3>
          <button onClick={onClose} className="text-txt-muted hover:text-txt-primary"><X size={16} /></button>
        </header>
        <div className="max-h-[calc(86vh-56px)] overflow-y-auto p-5">{children}</div>
      </div>
    </div>
  );
}

export function ConfirmDialog({ open, onClose, onConfirm, title, message, danger, busy }: {
  open: boolean; onClose: () => void; onConfirm: () => void;
  title: string; message: string; danger?: boolean; busy?: boolean;
}) {
  return (
    <Modal open={open} onClose={onClose} title={title}>
      <p className="text-sm leading-relaxed text-txt-secondary">{message}</p>
      <div className="mt-5 flex justify-end gap-2.5">
        <Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button variant={danger ? 'danger' : 'primary'} loading={busy} onClick={onConfirm}>
          Confirm
        </Button>
      </div>
    </Modal>
  );
}

/* ------------------------------------------------------------------ misc */

export interface TextAreaProps extends TextareaHTMLAttributes<HTMLTextAreaElement> {
  label?: string;
}

export const TextArea = forwardRef<HTMLTextAreaElement, TextAreaProps>(function TextArea(
  { label, className = '', ...rest }, ref,
) {
  return (
    <label className="block">
      {label && <span className="mb-1.5 block text-xs font-medium text-txt-secondary">{label}</span>}
      <textarea
        ref={ref}
        className={`w-full rounded-lg border border-border bg-bg-secondary px-3 py-2 text-sm text-txt-primary placeholder:text-txt-muted outline-none transition-colors focus:border-accent/70 ${className}`}
        {...rest}
      />
    </label>
  );
});

export function Mono({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <span className={`font-mono text-[12.5px] text-txt-secondary ${className}`}>{children}</span>;
}

export function useFormatting() {
  const fmtTime = (iso?: string | null) => {
    if (!iso) return '—';
    const d = new Date(iso.endsWith('Z') || iso.includes('+') ? iso : `${iso}Z`);
    return d.toLocaleString(undefined, {
      year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
    });
  };
  const fmtAgo = (iso?: string | null) => {
    if (!iso) return '—';
    const d = new Date(iso.endsWith('Z') || iso.includes('+') ? iso : `${iso}Z`);
    const diff = Math.floor((Date.now() - d.getTime()) / 1000);
    if (diff < 60) return `${Math.max(diff, 0)}s ago`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
  };
  return { fmtTime, fmtAgo };
}
