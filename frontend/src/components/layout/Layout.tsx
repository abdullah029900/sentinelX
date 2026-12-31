import { useEffect, useRef, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity, AlertTriangle, ArrowLeftRight, Bell, Bot, ChevronDown, Cog,
  Database, FileSearch, FileText, Globe2, LayoutDashboard, LogOut, Radar,
  ScanLine, Search, Shield, ShieldAlert, Terminal, TrendingUp,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { api } from '../../api/client';

const NAV: { section: string; items: { to: string; label: string; icon: any; perm?: string }[] }[] = [
  {
    section: 'Main',
    items: [
      { to: '/dashboard', label: 'Command Center', icon: LayoutDashboard },
      { to: '/overview', label: 'Security Overview', icon: TrendingUp },
    ],
  },
  {
    section: 'Blue Team',
    items: [
      { to: '/logs', label: 'Log Monitoring', icon: Terminal },
      { to: '/detection', label: 'Threat Detection', icon: Radar },
      { to: '/integrity', label: 'File Integrity', icon: FileSearch },
      { to: '/incidents', label: 'Incident Management', icon: ShieldAlert },
    ],
  },
  {
    section: 'Red Team',
    items: [
      { to: '/recon', label: 'Reconnaissance', icon: Globe2 },
      { to: '/scan', label: 'Network Assessment', icon: ScanLine },
      { to: '/websec', label: 'Web Security Assessment', icon: ArrowLeftRight },
    ],
  },
  {
    section: 'Intelligence',
    items: [
      { to: '/intel', label: 'Threat Intelligence', icon: Search },
      { to: '/investigate', label: 'Indicator Investigation', icon: FileSearch },
    ],
  },
  {
    section: 'Automation',
    items: [
      { to: '/automation', label: 'Automation Center', icon: Bot },
      { to: '/automation/history', label: 'Execution History', icon: Activity },
    ],
  },
  {
    section: 'Management',
    items: [
      { to: '/reports', label: 'Reports', icon: FileText },
      { to: '/audit', label: 'Audit Logs', icon: Database },
      { to: '/settings', label: 'Settings', icon: Cog },
    ],
  },
];

function Logo() {
  return (
    <div className="flex items-center gap-2.5">
      <div className="relative flex h-9 w-9 items-center justify-center rounded-lg border border-accent/40 bg-accent/10">
        <Shield size={18} className="text-accent" />
        <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-secondary shadow-glow" />
      </div>
      <div className="leading-tight">
        <p className="text-[15px] font-semibold tracking-[0.02em] text-txt-primary">
          Sentinel<span className="text-accent text-glow">X</span>
        </p>
        <p className="text-[9.5px] uppercase tracking-[0.22em] text-txt-muted">Cyber Intelligence</p>
      </div>
    </div>
  );
}

function Sidebar({ open, close }: { open: boolean; close: () => void }) {
  const { can } = useAuth();
  return (
    <>
      {open && <div className="fixed inset-0 z-30 bg-bg/70 backdrop-blur-sm lg:hidden" onClick={close} />}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-60 flex-col border-r border-border bg-bg-secondary transition-transform lg:translate-x-0
        ${open ? 'translate-x-0' : '-translate-x-full'}`}
      >
        <div className="flex items-center justify-between border-b border-border/70 px-5 py-4">
          <Logo />
          <button className="text-txt-muted lg:hidden" onClick={close}>✕</button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4">
          {NAV.map((group) => (
            <div key={group.section} className="mb-1">
              <p className="px-3 pb-1.5 pt-3 text-[10px] font-semibold uppercase tracking-[0.18em] text-txt-muted">
                {group.section}
              </p>
              {group.items.map(({ to, label, icon: Icon }) => (
                <NavLink
                  key={to}
                  to={to}
                  onClick={close}
                  className={({ isActive }) =>
                    `group relative my-0.5 flex items-center gap-2.5 rounded-lg px-3 py-2 text-[13px] font-medium transition-colors
                    ${isActive
                      ? 'bg-accent/10 text-accent'
                      : 'text-txt-secondary hover:bg-card-elevated hover:text-txt-primary'}`
                  }
                >
                  {({ isActive }) => (
                    <>
                      {isActive && <span className="absolute inset-y-1 left-0 w-[2px] rounded-full bg-accent" />}
                      <Icon size={15.5} className={isActive ? 'text-accent' : 'text-txt-muted group-hover:text-txt-secondary'} />
                      {label}
                    </>
                  )}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>

        <div className="border-t border-border/70 px-4 py-3">
          <p className="text-[10px] text-txt-muted">
            v1.0 — SOC Edition
          </p>
        </div>
      </aside>
    </>
  );
}

function Topbar({ onMenu }: { onMenu: () => void }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [menu, setMenu] = useState(false);
  const [notif, setNotif] = useState(false);
  const [alerts, setAlerts] = useState<any[]>([]);
  const ref = useRef<HTMLDivElement>(null);
  const location = useLocation();

  useEffect(() => {
    api('/detection/alerts?status=open&page_size=5')
      .then((d) => setAlerts(d.items ?? []))
      .catch(() => {});
  }, [location.pathname]);

  useEffect(() => {
    const onClick = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) { setMenu(false); setNotif(false); }
    };
    document.addEventListener('mousedown', onClick);
    return () => document.removeEventListener('mousedown', onClick);
  }, []);

  return (
    <header className="sticky top-0 z-20 flex items-center justify-between border-b border-border bg-bg/90 px-4 py-2.5 backdrop-blur-md lg:px-6">
      <div className="flex items-center gap-3">
        <button onClick={onMenu} className="rounded-lg border border-border p-1.5 text-txt-secondary lg:hidden">
          <Activity size={16} />
        </button>
        <div className="hidden items-center gap-2 rounded-md border border-secondary/40 bg-secondary/10 px-2.5 py-1 md:flex">
          <span className="h-1.5 w-1.5 animate-pulse-dot rounded-full bg-secondary" />
          <span className="text-[11px] font-medium text-secondary">Monitoring Active</span>
        </div>
      </div>

      <div ref={ref} className="flex items-center gap-2">
        {/* notifications */}
        <div className="relative">
          <button
            onClick={() => { setNotif(!notif); setMenu(false); }}
            className="relative rounded-lg border border-border bg-bg-secondary p-2 text-txt-secondary hover:text-txt-primary"
          >
            <Bell size={15} />
            {alerts.length > 0 && (
              <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-critical px-1 text-[9px] font-bold text-white">
                {alerts.length > 9 ? '9+' : alerts.length}
              </span>
            )}
          </button>
          {notif && (
            <div className="animate-slide-in absolute right-0 top-11 z-30 w-80 surface-card overflow-hidden">
              <p className="border-b border-border/60 px-4 py-2.5 text-xs font-semibold text-txt-primary">
                Open Alerts
              </p>
              <div className="max-h-72 overflow-y-auto">
                {alerts.length === 0 ? (
                  <p className="px-4 py-6 text-center text-xs text-txt-secondary">No open alerts — all clear.</p>
                ) : alerts.map((a) => (
                  <button
                    key={a.id}
                    onClick={() => { setNotif(false); navigate('/detection'); }}
                    className="block w-full border-b border-border/40 px-4 py-2.5 text-left transition-colors last:border-0 hover:bg-card-elevated"
                  >
                    <div className="flex items-center gap-2">
                      <AlertTriangle size={12} className={a.severity === 'critical' ? 'text-critical' : 'text-warning'} />
                      <p className="truncate text-xs font-medium text-txt-primary">{a.title}</p>
                    </div>
                    <p className="mt-1 truncate pl-5 text-[11px] text-txt-secondary">{a.description}</p>
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* profile */}
        <div className="relative">
          <button
            onClick={() => { setMenu(!menu); setNotif(false); }}
            className="flex items-center gap-2.5 rounded-lg border border-border bg-bg-secondary px-2.5 py-1.5 transition-colors hover:border-txt-muted"
          >
            <div className="flex h-6.5 w-6.5 items-center justify-center rounded-md bg-accent/15 text-[11px] font-semibold text-accent">
              {user?.name?.slice(0, 1).toUpperCase()}
            </div>
            <span className="hidden text-xs font-medium text-txt-primary sm:block">{user?.name}</span>
            <ChevronDown size={13} className="text-txt-muted" />
          </button>
          {menu && (
            <div className="animate-slide-in absolute right-0 top-11 z-30 w-56 surface-card overflow-hidden">
              <div className="border-b border-border/60 px-4 py-3">
                <p className="text-xs font-semibold text-txt-primary">{user?.name}</p>
                <p className="mt-0.5 text-[11px] text-txt-secondary">{user?.email}</p>
                <span className="mt-1.5 inline-block rounded border border-accent/40 bg-accent/10 px-1.5 py-0.5 text-[10px] uppercase tracking-wider text-accent">
                  {user?.role?.replace('_', ' ')}
                </span>
              </div>
              <button
                onClick={() => { setMenu(false); navigate('/settings'); }}
                className="flex w-full items-center gap-2.5 px-4 py-2.5 text-xs text-txt-secondary hover:bg-card-elevated hover:text-txt-primary"
              >
                <Cog size={14} /> Account & Settings
              </button>
              <button
                onClick={async () => { await logout(); navigate('/login'); }}
                className="flex w-full items-center gap-2.5 border-t border-border/60 px-4 py-2.5 text-xs text-critical hover:bg-critical/10"
              >
                <LogOut size={14} /> Sign out
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}

export default function Layout() {
  const [sidebar, setSidebar] = useState(false);
  const { loading } = useAuth();

  return (
    <div className="min-h-screen">
      <Sidebar open={sidebar} close={() => setSidebar(false)} />
      <div className="soc-grid-bg min-h-screen lg:pl-60">
        <Topbar onMenu={() => setSidebar(true)} />
        <main className="animate-fade-in mx-auto max-w-[1440px] px-4 py-6 lg:px-6">
          {loading ? null : <Outlet />}
        </main>
        <footer className="mx-auto max-w-[1440px] px-4 pb-6 pt-2 lg:px-6">
          <p className="border-t border-border/40 pt-4 text-[11px] text-txt-muted">
            SentinelX — Unified Cybersecurity Intelligence & Operations. Detection rules surface
            indicators of suspicious activity, not definitive attack attribution.
          </p>
        </footer>
      </div>
    </div>
  );
}
