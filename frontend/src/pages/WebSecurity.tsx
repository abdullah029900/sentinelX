import { useEffect, useState } from 'react';
import { Download, Lock } from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Badge, Button, Card, EmptyState, Mono, PageHeader, StatCard } from '../components/ui/primitives';
import type { WebSecResult } from '../api/types';

export default function WebSecurity() {
  const { can } = useAuth();
  const { toast } = useToast();
  const [targets, setTargets] = useState<any>(null);
  const [target, setTarget] = useState('');
  const [useHttps, setUseHttps] = useState(true);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<WebSecResult | null>(null);

  useEffect(() => { api('/redteam/targets').then(setTargets).catch(() => {}); }, []);

  const run = async () => {
    setBusy(true);
    setResult(null);
    try {
      const res = await api<WebSecResult>('/redteam/websec', {
        method: 'POST', body: JSON.stringify({ target: target.trim(), use_https: useHttps }),
      });
      setResult(res);
      if (!res.reachable) toast('warning', 'Target unreachable', res.error ?? 'No HTTP response received.');
      else {
        const crit = res.summary?.critical ?? 0;
        toast(crit ? 'error' : 'info', 'Assessment complete',
          `${crit} critical, ${res.summary?.high ?? 0} high, ${res.summary?.medium ?? 0} medium findings on ${res.url}.`);
      }
    } catch (e: any) {
      toast('error', 'Assessment failed', e?.detail ?? 'Target not authorized');
    } finally {
      setBusy(false);
    }
  };

  const exportJson = () => {
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinelx_websec_${target.replace(/[^a-z0-9.-]/gi, '_')}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <>
      <PageHeader
        title="Web Security Assessment"
        subtitle="Non-invasive configuration checks — headers, TLS, cookies, methods"
        actions={<Badge tone="green">Passive checks only</Badge>}
      />

      <Card className="mb-4" title="Authorized Targets">
        <div className="flex flex-wrap items-center gap-2">
          {(targets?.targets ?? []).map((t: string) => (
            <button key={t} onClick={() => setTarget(t)}
              className={`rounded-lg border px-3 py-1.5 font-mono text-xs transition-colors ${
                target === t ? 'border-accent bg-accent/10 text-accent' : 'border-border bg-bg-secondary text-txt-secondary hover:border-txt-muted'}`}>
              {t}
            </button>
          ))}
          {targets?.targets?.length === 0 && (
            <p className="text-xs text-txt-secondary">No authorized targets. Add them in Settings (administrator).</p>
          )}
        </div>
      </Card>

      <Card title="Assess Target">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && !busy && run()}
            placeholder="authorized host…"
            className="flex-1 rounded-lg border border-border bg-bg-secondary px-3 py-2 font-mono text-sm text-txt-primary placeholder:text-txt-muted outline-none focus:border-accent/70"
          />
          <label className="flex items-center gap-2 text-xs text-txt-secondary">
            <input type="checkbox" checked={useHttps} onChange={(e) => setUseHttps(e.target.checked)}
              className="h-3.5 w-3.5 accent-[#00E5FF]" />
            HTTPS
          </label>
          <Button icon={<Lock size={14} />} loading={busy} disabled={!can('redteam: scan')} onClick={run}>
            Run Assessment
          </Button>
        </div>
      </Card>

      {result && (
        <>
          <div className="mt-4 grid grid-cols-2 gap-4 xl:grid-cols-4">
            <StatCard label="Critical Findings" value={result.summary?.critical ?? 0} tone="red" />
            <StatCard label="High Findings" value={result.summary?.high ?? 0} tone="amber" />
            <StatCard label="Medium Findings" value={result.summary?.medium ?? 0} tone="accent" />
            <StatCard label="Low Findings" value={result.summary?.low ?? 0} tone="green" />
          </div>

          <Card className="mt-4" title="Target Information" subtitle={result.url}>
            <div className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
              <div className="flex justify-between rounded-lg bg-bg-secondary px-3 py-2">
                <span className="text-txt-secondary">Reachable</span>
                <Badge tone={result.reachable ? 'green' : 'red'}>{result.reachable ? 'yes' : 'no'}</Badge>
              </div>
              {result.status_code !== undefined && (
                <div className="flex justify-between rounded-lg bg-bg-secondary px-3 py-2">
                  <span className="text-txt-secondary">Status code</span><Mono>{result.status_code}</Mono>
                </div>
              )}
              {result.title && (
                <div className="flex justify-between rounded-lg bg-bg-secondary px-3 py-2">
                  <span className="text-txt-secondary">Page title</span><span className="truncate">{result.title}</span>
                </div>
              )}
              {result.tls ? (
                <>
                  <div className="flex justify-between rounded-lg bg-bg-secondary px-3 py-2">
                    <span className="text-txt-secondary">Cert expires in</span>
                    <Mono className={result.tls.days_remaining !== undefined && result.tls.days_remaining < 30 ? 'text-warning' : 'text-txt-primary'}>
                      {result.tls.days_remaining} days
                    </Mono>
                  </div>
                  <div className="flex justify-between rounded-lg bg-bg-secondary px-3 py-2">
                    <span className="text-txt-secondary">Issuer</span>
                    <Mono className="max-w-[60%] truncate">{result.tls.issuer?.[0]?.[0]?.[1] ?? '—'}</Mono>
                  </div>
                </>
              ) : (
                <div className="flex justify-between rounded-lg bg-bg-secondary px-3 py-2">
                  <span className="text-txt-secondary">TLS</span><span className="text-critical">not in use</span>
                </div>
              )}
            </div>
          </Card>

          <Card className="mt-4" title={`Identified Weaknesses (${result.findings.length})`}
            actions={<Button size="sm" variant="outline" icon={<Download size={13} />} onClick={exportJson}>Export JSON</Button>}>
            {result.findings.length ? (
              <div className="space-y-2.5">
                {result.findings.map((f) => (
                  <div key={f.id} className="rounded-lg border border-border/60 bg-bg-secondary px-4 py-3">
                    <div className="flex items-center gap-2.5">
                      <Badge tone={f.severity === 'critical' ? 'red' : f.severity === 'high' ? 'red' : f.severity === 'medium' ? 'amber' : 'neutral'}>
                        {f.severity}
                      </Badge>
                      <p className="text-[13px] font-medium text-txt-primary">{f.title}</p>
                    </div>
                    <p className="mt-1.5 text-xs leading-relaxed text-txt-secondary">{f.description}</p>
                    <p className="mt-1.5 border-l-2 border-secondary/60 pl-2.5 text-xs text-txt-muted">
                      <span className="font-medium text-secondary">Recommendation:</span> {f.recommendation}
                    </p>
                  </div>
                ))}
              </div>
            ) : (
              <EmptyState title="No weaknesses detected" message="The target passed all passive configuration checks." />
            )}
          </Card>
        </>
      )}
    </>
  );
}
