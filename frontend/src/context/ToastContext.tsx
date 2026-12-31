import { createContext, useCallback, useContext, useState } from 'react';
import type { ReactNode } from 'react';
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react';

export type ToastKind = 'success' | 'error' | 'info' | 'warning';

interface Toast {
  id: number;
  kind: ToastKind;
  title: string;
  message?: string;
}

interface ToastCtx {
  toast: (kind: ToastKind, title: string, message?: string) => void;
}

const ToastContext = createContext<ToastCtx | null>(null);
let nextId = 1;

const ICONS: Record<ToastKind, ReactNode> = {
  success: <CheckCircle2 size={16} className="text-secondary" />,
  error: <XCircle size={16} className="text-critical" />,
  warning: <AlertTriangle size={16} className="text-warning" />,
  info: <Info size={16} className="text-accent" />,
};

const BORDER: Record<ToastKind, string> = {
  success: 'border-secondary/50',
  error: 'border-critical/50',
  warning: 'border-warning/50',
  info: 'border-accent/40',
};

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);

  const dismiss = useCallback((id: number) => {
    setToasts((list) => list.filter((t) => t.id !== id));
  }, []);

  const toast = useCallback((kind: ToastKind, title: string, message?: string) => {
    const id = nextId++;
    setToasts((list) => [...list.slice(-4), { id, kind, title, message }]);
    setTimeout(() => dismiss(id), 5200);
  }, [dismiss]);

  return (
    <ToastContext.Provider value={{ toast }}>
      {children}
      <div className="fixed bottom-4 right-4 z-[100] flex w-96 max-w-[92vw] flex-col gap-2">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`animate-slide-in flex items-start gap-3 rounded-lg border ${BORDER[t.kind]} bg-card-elevated/95 px-4 py-3 shadow-card backdrop-blur`}
          >
            <div className="mt-0.5">{ICONS[t.kind]}</div>
            <div className="min-w-0 flex-1">
              <p className="text-sm font-medium text-txt-primary">{t.title}</p>
              {t.message && <p className="mt-0.5 text-xs leading-relaxed text-txt-secondary">{t.message}</p>}
            </div>
            <button onClick={() => dismiss(t.id)} className="text-txt-muted hover:text-txt-primary">
              <X size={14} />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastCtx {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used inside ToastProvider');
  return ctx;
}
