import { useEffect, useState } from 'react';
import { Radar, ScanLine } from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Badge, Button, Card, EmptyState, Mono, PageHeader, Select, StatusDot, useFormatting } from '../components/ui/primitives';
import type { ScanResult } from '../api/types';

const PORT_PRESETS = [
  { label: 'Top 100 (quick)', value: '21,22,23,25,53,80,110,111,135,139,143,443,445,465,587,993,995,1433,1521,2049,3306,3389,5432,5900,6379,8080,8443,9200,27017,11211' },
  { label: 'Well-known (1-1024)', value: '1-1024' },
  { label: 'Extended (1-10000)', value: '1-10000' },
];

export default function NetworkScan() {
  const { can } = useAuth();
  const { toast } = useToast();
  const { fmtTime, fmtAgo } = useFormatting();
  const [targets, setTargets] = useState<any>(null);
  const [form, setForm] = useState({ target: '', ports: PORT_PRESETS[0].value, timeout: 2 });
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [history, setHistory] = useState<ScanResult[]>([]);

  useEffect(() => {
    api('/redteam/targets').then(setTargets).catch(() => {});
    api('/redteam/scans?limit=15').then(setHistory).catch(() => {});
  }, []);

  const run = async () => {
    setBusy(true);
    setResult(null);
    try {
      const res = await api<ScanResult>('/redteam/scan', {
        method: 'POST',
        body: JSON.stringify({ target: form.target.trim(), ports: form.ports, timeout: Number(form.timeout) }),
      });
      setResult(res);
      if (res.status === 'failed') {
        toast('error', 'Scan failed', res.result?.error ?? 'Unknown error');
      } else {
        toast(res.ports_found ? 'warning' : 'info', 'Scan completed',
          res.ports_found ? `${res.ports_found} open port(s) on ${res.target}.` : 'No open ports found in range.');
      }
      api('/redteam/scans?limit=15').then(setHistory).catch(() => {});
    } catch (e: any) {
      toast('error', 'Scan rejected', e?.detail ?? 'Target not authorized');
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Network Assessment"
        subtitle="Authorized port & service discovery (nmap when available; built-in TCP connect scanner otherwise)"
        actions={<Badge tone="red">Authorized targets only</Badge>}
      />

      <Card className="mb-4" title="Authorized Targets" subtitle="Only these targets can be scanned — enforced by the backend">
        <div className="flex flex-wrap items-center gap-2">
          {(targets?.targets ?? []).map((t: string) => (
            <button key={t} onClick={() => setForm({ ...form, target: t })}
              className={`rounded-lg border px-3 py-1.5 font-mono text-xs transition-colors ${
                form.target === t ? 'border-accent bg-accent/10 text-accent' : 'border-border bg-bg-secondary text-txt-secondary hover:border-txt-muted'}`}>
              {t}
            </button>
          ))}
          {targets?.targets?.length === 0 && (
            <p className="text-xs text-txt-secondary">No authorized targets. An administrator must configure them in Settings first.</p>
          )}
        </div>
        <p className="mt-3 text-[11px] text-txt-muted">
          {targets?.nmap_available
            ? 'nmap detected — service and version detection enabled.'
            : 'nmap is not installed on this host. Scans use the built-in TCP connect scanner; service names are inferred from port numbers and results are labelled accordingly.'}
        </p>
      </Card>

      <Card title="Configure & Run Scan">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
          <input
            value={form.target}
            onChange={(e) => setForm({ ...form, target: e.target.value })}
            placeholder="authorized target…"
            className="rounded-lg border border-border bg-bg-secondary px-3 py-2 font-mono text-sm text-txt-primary placeholder:text-txt-muted outline-none focus:border-accent/70 sm:col-span-2"
          />
          <Select value={form.ports} onChange={(e) => setForm({ ...form, ports: e.target.value })}>
            {PORT_PRESETS.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
          </Select>
          <div className="flex gap-2">
            <Button className="flex-1" icon={<ScanLine size={14} />} loading={busy}
              disabled={!can('redteam: scan')} onClick={run}>Scan</Button>
          </div>
        </div>
        {form.ports.includes('-') && (
          <p className="mt-2 text-[11px] text-txt-muted">Large ranges are capped at 4096 ports per scan to keep assessments bounded.</p>
        )}
      </Card>

      {result && (
        <Card className="mt-4" title={`Scan Result — ${result.target}`}
          subtitle={`${result.scanner} backend · ${fmtTime(result.started_at)}`}
          actions={result.status === 'completed' ? <Badge tone="green">completed</Badge> : <Badge tone="red">failed</Badge>}>
          {result.result?.note && (
            <p className="mb-3 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-[11px] text-warning">{result.result.note}</p>
          )}
          {result.result?.error && (
            <p className="mb-3 rounded-lg border border-critical/40 bg-critical/10 px-3 py-2 text-[11px] text-critical">{result.result.error}</p>
          )}
          {(result.result?.hosts ?? []).map((h) => (
            <div key={h.ip} className="mb-3">
              <div className="mb-2 flex items-center gap-2">
                <Mono className="text-[12.5px] text-txt-primary">{h.ip}</Mono>
                {h.hostnames?.map((n: string) => <Badge key={n} tone="neutral">{n}</Badge>)}
              </div>
              {h.open_ports.length ? (
                <div className="overflow-hidden rounded-lg border border-border/70">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-bg-secondary text-txt-secondary">
                      <tr>
                        <th className="px-3 py-2 font-medium">Port</th>
                        <th className="px-3 py-2 font-medium">Proto</th>
                        <th className="px-3 py-2 font-medium">Service</th>
                        <th className="px-3 py-2 font-medium">Product / Version</th>
                      </tr>
                    </thead>
                    <tbody>
                      {h.open_ports.map((p) => (
                        <tr key={`${p.port}${p.protocol}`} className="border-t border-border/40 hover:bg-card-elevated/50">
                          <td className="px-3 py-1.5 font-mono text-accent">{p.port}</td>
                          <td className="px-3 py-1.5 text-txt-secondary">{p.protocol}</td>
                          <td className="px-3 py-1.5 text-txt-secondary">{p.service ?? 'unknown'}</td>
                          <td className="px-3 py-1.5 font-mono text-[11px] text-txt-muted">
                            {[p.product, p.version].filter(Boolean).join(' ') || '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="rounded-lg border border-border/60 bg-bg-secondary px-3 py-2.5 text-xs text-txt-muted">No open ports in the scanned range.</p>
              )}
            </div>
          ))}
        </Card>
      )}

      <Card className="mt-4" title="Assessment History" subtitle="All scans are audited">
        {history.length ? (
          <div className="space-y-2">
            {history.map((s) => (
              <button key={s.id} onClick={() => setResult(s)}
                className="flex w-full items-center justify-between gap-3 rounded-lg border border-border/60 bg-bg-secondary px-3.5 py-2.5 text-left transition-colors hover:border-txt-muted">
                <div>
                  <Mono className="text-[12px]">{s.target}</Mono>
                  <p className="mt-0.5 text-[11px] text-txt-muted">{s.scanner} · {fmtAgo(s.started_at)} · by {(s.started_by ?? 'unknown').split('@')[0]}</p>
                </div>
                <div className="flex items-center gap-2.5">
                  <Mono className="text-[11px]">{s.ports_found} open</Mono>
                  <StatusDot status={s.status} />
                </div>
              </button>
            ))}
          </div>
        ) : <EmptyState title="No scans recorded" message="Run an authorized assessment to populate history." />}
      </Card>
    </>
  );
}
