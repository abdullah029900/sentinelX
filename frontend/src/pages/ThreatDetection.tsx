import { useCallback, useEffect, useState } from 'react';
import { Play, ShieldCheck } from 'lucide-react';
import { api, qs } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Badge, Button, Card, EmptyState, Mono, PageHeader, Select, SeverityBadge, useFormatting } from '../components/ui/primitives';
import { DataTable } from '../components/ui/DataTable';
import type { Alert } from '../api/types';
import type { Column } from '../components/ui/DataTable';

export default function ThreatDetection() {
  const { can } = useAuth();
  const { toast } = useToast();
  const { fmtTime, fmtAgo } = useFormatting();
  const [rules, setRules] = useState<any>(null);
  const [alerts, setAlerts] = useState<{ items: Alert[]; total: number }>({ items: [], total: 0 });
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [filters, setFilters] = useState({ status: 'open', severity: '', q: '' });
  const [page, setPage] = useState(1);
  const [lastRun, setLastRun] = useState<any>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [r, a] = await Promise.all([
        api('/detection/rules'),
        api(`/detection/alerts${qs({ ...filters, page, page_size: 20 })}`),
      ]);
      setRules(r); setAlerts(a);
    } finally {
      setLoading(false);
    }
  }, [filters, page]);

  useEffect(() => { load(); }, [load]);

  const runDetection = async () => {
    setRunning(true);
    try {
      const res = await api('/detection/run?window_minutes=1440', { method: 'POST' });
      setLastRun(res);
      toast(res.findings ? 'success' : 'info',
        `${res.findings} findings — ${res.new_alerts} new alerts`,
        res.findings ? `${res.new_incidents} incident(s) auto-created for critical/high findings.` : 'No rule thresholds exceeded in the analysis window.');
      load();
    } catch (e: any) {
      toast('error', 'Detection run failed', e?.detail);
    } finally {
      setRunning(false);
    }
  };

  const setAlertStatus = async (alert: Alert, status: string) => {
    try {
      await api(`/detection/alerts/${alert.id}`, { method: 'PATCH', body: JSON.stringify({ status }) });
      toast('success', 'Alert updated', `"${alert.title}" → ${status}.`);
      load();
    } catch (e: any) {
      toast('error', 'Update failed', e?.detail);
    }
  };

  const columns: Column<Alert>[] = [
    { key: 'created_at', header: 'Raised', render: (a) => <Mono className="text-[11px]">{fmtAgo(a.created_at)}</Mono> },
    { key: 'rule_id', header: 'Rule', render: (a) => <Badge tone="accent">{a.rule_id}</Badge> },
    { key: 'title', header: 'Title', render: (a) => (
      <div>
        <p className="text-[12.5px] font-medium text-txt-primary">{a.title}</p>
        <p className="mt-0.5 max-w-xl truncate text-[11px] text-txt-secondary">{a.description}</p>
      </div>
    ) },
    { key: 'severity', header: 'Severity', sortable: true, render: (a) => <SeverityBadge severity={a.severity} /> },
    { key: 'status', header: 'Status', render: (a) => (
      <select
        disabled={!can('manage: alerts')}
        value={a.status}
        onChange={(e) => setAlertStatus(a, e.target.value)}
        className="rounded border border-border bg-bg-secondary px-1.5 py-1 text-[11px] text-txt-secondary outline-none focus:border-accent/60"
      >
        <option value="open">open</option>
        <option value="acknowledged">acknowledged</option>
        <option value="resolved">resolved</option>
      </select>
    ) },
  ];

  return (
    <>
      <PageHeader
        title="Threat Detection"
        subtitle="Rule-based detection engine over the event stream"
        actions={
          can('manage: alerts') && (
            <Button icon={<Play size={14} />} loading={running} onClick={runDetection}>
              Run Detection Engine
            </Button>
          )
        }
      />

      <Card className="mb-4" title="Detection Rules" subtitle="Heuristic indicators — not definitive attack attribution"
        actions={<Badge tone="neutral">{rules?.rules?.length ?? 0} rules active</Badge>}>
        <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
          {(rules?.rules ?? []).map((r: any) => (
            <div key={r.id} className="flex items-center justify-between gap-3 rounded-lg border border-border/60 bg-bg-secondary px-3.5 py-2.5">
              <div className="flex items-center gap-2.5">
                <ShieldCheck size={14} className="text-accent" />
                <div>
                  <p className="text-[12.5px] font-medium text-txt-primary">{r.name}</p>
                  <Mono className="text-[10px]">{r.id}</Mono>
                </div>
              </div>
              {r.threshold !== null && r.threshold !== undefined && (
                <Badge tone="neutral">threshold: {r.threshold}</Badge>
              )}
            </div>
          ))}
          {rules?.rules?.length === 0 && <EmptyState title="No rules loaded" />}
        </div>
        {rules?.disclaimer && (
          <p className="mt-3 border-t border-border/60 pt-3 text-[11px] leading-relaxed text-txt-muted">
            {rules.disclaimer}
          </p>
        )}
        {rules?.thresholds && (
          <div className="mt-3 flex flex-wrap gap-2">
            {Object.entries(rules.thresholds).map(([k, v]) => (
              <Mono key={k} className="rounded border border-border/60 px-2 py-0.5 text-[10px]">
                {k}=<span className="text-accent">{String(v)}</span>
              </Mono>
            ))}
          </div>
        )}
      </Card>

      {lastRun && (
        <Card className="mb-4" title="Last Analysis Run">
          <div className="flex flex-wrap items-center gap-4">
            <div><p className="text-lg font-semibold text-txt-primary">{lastRun.findings}</p><p className="text-[11px] text-txt-muted">findings</p></div>
            <div><p className="text-lg font-semibold text-warning">{lastRun.new_alerts}</p><p className="text-[11px] text-txt-muted">new alerts</p></div>
            <div><p className="text-lg font-semibold text-critical">{lastRun.new_incidents}</p><p className="text-[11px] text-txt-muted">incidents created</p></div>
            <div><p className="text-lg font-semibold text-txt-secondary">{lastRun.window_minutes}m</p><p className="text-[11px] text-txt-muted">analysis window</p></div>
          </div>
        </Card>
      )}

      <Card title="Alert Queue" subtitle="Raised by detection rules"
        actions={
          <div className="flex gap-2">
            <Select value={filters.status} onChange={(e) => { setFilters({ ...filters, status: e.target.value }); setPage(1); }}>
              <option value="">All statuses</option>
              <option value="open">Open</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="resolved">Resolved</option>
            </Select>
            <Select value={filters.severity} onChange={(e) => { setFilters({ ...filters, severity: e.target.value }); setPage(1); }}>
              <option value="">All severities</option>
              {['critical', 'high', 'medium', 'low', 'info'].map((s) => <option key={s} value={s}>{s}</option>)}
            </Select>
          </div>
        }>
        <DataTable
          rows={alerts.items} columns={columns} rowKey={(a) => a.id}
          loading={loading} page={page} total={alerts.total}
          onPageChange={setPage}
          empty={<EmptyState title="No alerts in this view"
            message="Run the detection engine against ingested events to surface suspicious activity." />}
        />
      </Card>
    </>
  );
}
