import { useEffect, useState } from 'react';
import { KeyRound, Save, ShieldAlert, UserCog } from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Badge, Button, Card, ConfirmDialog, EmptyState, Input, Mono, PageHeader, Select, useFormatting } from '../components/ui/primitives';
import { DataTable } from '../components/ui/DataTable';
import type { User } from '../api/types';
import type { Column } from '../components/ui/DataTable';

const THRESHOLD_LABELS: Record<string, string> = {
  brute_force_threshold: 'Failed logins before brute-force alert',
  brute_force_window_minutes: 'Brute-force analysis window (minutes)',
  failed_login_alert_threshold: 'Failed logins per account before alert',
  off_hours_start: 'Off-hours window start (hour)',
  off_hours_end: 'Off-hours window end (hour)',
};

export default function Settings() {
  const { can, user } = useAuth();
  const { toast } = useToast();
  const { fmtTime } = useFormatting();
  const [settings, setSettings] = useState<any>(null);
  const [users, setUsers] = useState<User[]>([]);
  const [targets, setTargets] = useState('');
  const [thresholds, setThresholds] = useState<Record<string, number>>({});
  const [keys, setKeys] = useState({ virustotal: '', abuseipdb: '' });
  const [sched, setSched] = useState({ enabled: false, detection_interval_minutes: 15, fim_verify_interval_minutes: 60 });
  const [busy, setBusy] = useState(false);
  const [pwd, setPwd] = useState({ current: '', next: '', confirm: '' });
  const [confirm, setConfirm] = useState<{ fn: () => Promise<void>; title: string; message: string } | null>(null);

  useEffect(() => { refresh(); }, []);

  const refresh = async () => {
    try {
      const s = await api('/admin/settings');
      setSettings(s);
      setTargets(s.authorized_targets ?? '');
      setThresholds(s.detection_thresholds ?? {});
      if (s.scheduler) setSched(s.scheduler);
      if (can('admin: users')) {
        api('/auth/users').then((u) => setUsers(u)).catch(() => {});
      }
    } catch (e: any) {
      toast('error', 'Failed to load settings', e?.detail);
    }
  };

  const save = async (section: string, payload: Record<string, any>) => {
    setBusy(true);
    try {
      await api('/admin/settings', { method: 'PUT', body: JSON.stringify(payload) });
      toast('success', `${section} saved`, 'Changes take effect immediately.');
      refresh();
    } catch (e: any) {
      toast('error', 'Save failed', e?.detail);
    } finally {
      setBusy(false);
    }
  };

  const changePassword = async () => {
    if (pwd.next !== pwd.confirm) { toast('warning', 'Passwords do not match'); return; }
    setBusy(true);
    try {
      await api('/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ current_password: pwd.current, new_password: pwd.next }),
      });
      toast('success', 'Password changed', 'Use your new password on next sign-in.');
      setPwd({ current: '', next: '', confirm: '' });
    } catch (e: any) {
      toast('error', 'Change failed', e?.detail);
    } finally {
      setBusy(false);
    }
  };

  const changeRole = async (u: User, role: string) => {
    setConfirm({
      title: 'Change user role',
      message: `Grant ${u.email} the ${role} role? Backend permissions change immediately — this action is audited.`,
      fn: async () => {
        try {
          await api(`/auth/users/${u.id}/role`, { method: 'PATCH', body: JSON.stringify({ role }) });
          toast('success', 'Role updated', `${u.email} → ${role}`);
          api('/auth/users').then(setUsers).catch(() => {});
        } catch (e: any) {
          toast('error', 'Role change failed', e?.detail);
        }
      },
    });
  };

  const toggleUser = async (u: User) => {
    setConfirm({
      title: u.is_active ? 'Disable account' : 'Enable account',
      message: `${u.is_active ? 'Disable' : 'Re-enable'} ${u.email}? Disabled users cannot sign in; existing tokens become invalid on next request.`,
      fn: async () => {
        try {
          await api(`/auth/users/${u.id}/status`, { method: 'PATCH' });
          toast('success', 'Account updated');
          api('/auth/users').then(setUsers).catch(() => {});
        } catch (e: any) {
          toast('error', 'Failed', e?.detail);
        }
      },
    });
  };

  const userColumns: Column<User>[] = [
    { key: 'name', header: 'User', render: (u) => (
      <div>
        <p className="text-[13px] text-txt-primary">{u.name}</p>
        <Mono className="text-[10.5px]">{u.email}</Mono>
      </div>
    ) },
    {
      key: 'role', header: 'Role',
      render: (u) => can('admin: users') && u.id !== user?.id ? (
        <select value={u.role} onChange={(e) => changeRole(u, e.target.value)}
          className="rounded border border-border bg-bg-secondary px-2 py-1 text-[11px] text-txt-secondary outline-none focus:border-accent/60">
          {['administrator', 'soc_analyst', 'security_engineer', 'viewer'].map((r) => <option key={r} value={r}>{r.replace('_', ' ')}</option>)}
        </select>
      ) : <Badge tone={u.role === 'administrator' ? 'red' : u.role === 'viewer' ? 'neutral' : 'accent'}>{u.role.replace('_', ' ')}</Badge>,
    },
    { key: 'is_active', header: 'Status', render: (u) => <Badge tone={u.is_active ? 'green' : 'red'}>{u.is_active ? 'active' : 'disabled'}</Badge> },
    { key: 'created_at', header: 'Joined', render: (u) => <Mono className="text-[11px]">{fmtTime(u.created_at).split(' ').slice(0, 3).join(' ')}</Mono> },
    {
      key: 'actions', header: '', sortable: false,
      render: (u) => can('admin: users') && u.id !== user?.id ? (
        <Button size="sm" variant="ghost" onClick={() => toggleUser(u)}>
          {u.is_active ? 'Disable' : 'Enable'}
        </Button>
      ) : null,
    },
  ];

  return (
    <>
      <PageHeader title="Settings" subtitle="Platform configuration, integrations, thresholds and user administration" />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* account */}
        <Card title="Account Security" subtitle="Change your password">
          <div className="space-y-3.5">
            <Input label="Current password" type="password" value={pwd.current}
              onChange={(e) => setPwd({ ...pwd, current: e.target.value })} />
            <Input label="New password" type="password" value={pwd.next}
              onChange={(e) => setPwd({ ...pwd, next: e.target.value })} />
            <Input label="Confirm new password" type="password" value={pwd.confirm}
              onChange={(e) => setPwd({ ...pwd, confirm: e.target.value })} />
            <Button icon={<KeyRound size={14} />} loading={busy} onClick={changePassword}>Change Password</Button>
            <p className="text-[11px] leading-relaxed text-txt-muted">
              Minimum 8 characters with uppercase, lowercase and a digit. Enforced client- and server-side.
            </p>
          </div>
        </Card>

        {/* integrations */}
        <Card title="Threat Intelligence Integrations" subtitle="API keys are stored server-side and never exposed in full">
          <div className="space-y-4">
            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <span className="text-xs font-medium text-txt-secondary">VirusTotal</span>
                <Badge tone={settings?.integrations?.virustotal?.configured ? 'green' : 'amber'}>
                  {settings?.integrations?.virustotal?.configured ? 'configured' : 'not configured'}
                </Badge>
              </div>
              <Input mono type="password" placeholder={settings?.integrations?.virustotal?.key_preview || 'paste API key…'}
                value={keys.virustotal} onChange={(e) => setKeys({ ...keys, virustotal: e.target.value })} />
            </div>
            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <span className="text-xs font-medium text-txt-secondary">AbuseIPDB</span>
                <Badge tone={settings?.integrations?.abuseipdb?.configured ? 'green' : 'amber'}>
                  {settings?.integrations?.abuseipdb?.configured ? 'configured' : 'not configured'}
                </Badge>
              </div>
              <Input mono type="password" placeholder={settings?.integrations?.abuseipdb?.key_preview || 'paste API key…'}
                value={keys.abuseipdb} onChange={(e) => setKeys({ ...keys, abuseipdb: e.target.value })} />
            </div>
            <Button icon={<Save size={14} />} loading={busy} disabled={!can('admin: settings')}
              onClick={() => save('Integration keys', {
                virustotal_api_key: keys.virustotal, abuseipdb_api_key: keys.abuseipdb,
              })}>
              Save Integration Keys
            </Button>
            {!can('admin: settings') && <p className="text-[11px] text-txt-muted">Administrator role required to manage integrations.</p>}
          </div>
        </Card>

        {/* authorized targets */}
        <Card title="Authorized Assessment Targets" subtitle="Red Team scans and assessments are hard-restricted to this list">
          <textarea
            rows={3} value={targets} disabled={!can('admin: settings')}
            onChange={(e) => setTargets(e.target.value)}
            placeholder="127.0.0.1, localhost, 10.0.0.5, your-domain.com"
            className="w-full rounded-lg border border-border bg-bg-secondary px-3 py-2 font-mono text-[12px] text-txt-primary placeholder:text-txt-muted outline-none focus:border-accent/70 disabled:opacity-60"
          />
          <div className="mt-2 flex items-center justify-between">
            <Mono className="text-[10.5px] text-txt-muted">comma-separated IPs / hostnames</Mono>
            <Button size="sm" icon={<ShieldAlert size={13} />} loading={busy} disabled={!can('admin: settings')}
              onClick={() => save('Authorized targets', { authorized_targets: targets })}>
              Save Targets
            </Button>
          </div>
          <p className="mt-3 rounded-lg border border-critical/30 bg-critical/10 p-3 text-[11px] leading-relaxed text-txt-secondary">
            Safety boundary: requests to scan anything <span className="font-semibold text-critical">not on this list are rejected with 403 and audited</span>.
            Only ever authorize systems you own or are explicitly permitted to test.
          </p>
        </Card>

        {/* thresholds */}
        <Card title="Detection Thresholds" subtitle="Tunable rule parameters — effective immediately">
          <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
            {Object.keys(THRESHOLD_LABELS).map((k) => (
              <Input key={k} label={THRESHOLD_LABELS[k]} type="number" mono disabled={!can('admin: settings')}
                value={thresholds[k] ?? ''} onChange={(e) => setThresholds({ ...thresholds, [k]: Number(e.target.value) })} />
            ))}
          </div>
          <Button size="sm" className="mt-4" loading={busy} disabled={!can('admin: settings')}
            onClick={() => save('Detection thresholds', { detection_thresholds: thresholds })}>
            Save Thresholds
          </Button>
        </Card>

        {/* background scheduler */}
        <Card title="Background Security Scheduler" subtitle="Periodic detection sweeps & FIM verification">
          <label className="flex cursor-pointer items-center justify-between gap-3 rounded-lg border border-border/60 bg-bg-secondary px-3.5 py-2.5">
            <span className="text-xs text-txt-secondary">Scheduler enabled</span>
            <span className="flex items-center gap-2.5">
              <Badge tone={sched.enabled ? 'green' : 'neutral'}>{sched.enabled ? 'active' : 'paused'}</Badge>
              <input type="checkbox" checked={sched.enabled} disabled={!can('admin: settings')}
                onChange={(e) => setSched({ ...sched, enabled: e.target.checked })}
                className="h-3.5 w-3.5 accent-[#00E5FF]" />
            </span>
          </label>
          <div className="mt-3.5 grid grid-cols-1 gap-3.5 sm:grid-cols-2">
            <Input label="Detection sweep every (minutes)" type="number" mono disabled={!can('admin: settings')}
              value={sched.detection_interval_minutes}
              onChange={(e) => setSched({ ...sched, detection_interval_minutes: Number(e.target.value) })} />
            <Input label="FIM verification every (minutes)" type="number" mono disabled={!can('admin: settings')}
              value={sched.fim_verify_interval_minutes}
              onChange={(e) => setSched({ ...sched, fim_verify_interval_minutes: Number(e.target.value) })} />
          </div>
          <Button size="sm" className="mt-4" loading={busy} disabled={!can('admin: settings')}
            onClick={() => save('Scheduler', {
              scheduler_enabled: sched.enabled,
              detection_interval_minutes: sched.detection_interval_minutes,
              fim_verify_interval_minutes: sched.fim_verify_interval_minutes,
            })}>
            Save Scheduler
          </Button>
          <p className="mt-3 text-[11px] leading-relaxed text-txt-muted">
            Scheduled runs execute the same validated detection &amp; FIM logic as manual runs; every execution is
            audited (triggered_by: scheduler) and its alerts appear in Threat Detection. Changes take effect within
            ~30 seconds — no restart needed.
          </p>
        </Card>
      </div>

      {/* users */}
      {can('admin: users') && (
        <Card className="mt-4" title="User Management" subtitle="Roles are enforced by the backend on every endpoint">
          <DataTable rows={users} columns={userColumns} rowKey={(u) => u.id}
            empty={<EmptyState title="No users found" />} dense />
        </Card>
      )}

      <Card className="mt-4" title="Environment">
        <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-3">
          <div className="rounded-lg bg-bg-secondary px-3 py-2"><p className="text-txt-muted">Environment</p><Mono>{settings?.environment ?? '—'}</Mono></div>
          <div className="rounded-lg bg-bg-secondary px-3 py-2"><p className="text-txt-muted">nmap</p><Mono>{settings?.nmap_available ? 'available' : 'not installed'}</Mono></div>
          <div className="rounded-lg bg-bg-secondary px-3 py-2"><p className="text-txt-muted">Your role</p><Mono>{user?.role}</Mono></div>
        </div>
      </Card>

      <ConfirmDialog
        open={!!confirm}
        onClose={() => setConfirm(null)}
        title={confirm?.title ?? ''}
        message={confirm?.message ?? ''}
        onConfirm={async () => { await confirm?.fn(); setConfirm(null); }}
      />
    </>
  );
}
