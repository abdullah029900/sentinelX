import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Globe2, Search } from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Badge, Button, Card, EmptyState, Mono, PageHeader } from '../components/ui/primitives';
import type { ReconResult } from '../api/types';

export default function Recon() {
  const { can } = useAuth();
  const { toast } = useToast();
  const [targets, setTargets] = useState<any>(null);
  const [target, setTarget] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ReconResult | null>(null);

  useEffect(() => {
    api('/redteam/targets').then(setTargets).catch(() => {});
  }, []);

  const run = async () => {
    setBusy(true);
    setResult(null);
    try {
      const res = await api<ReconResult>('/redteam/recon', { method: 'POST', body: JSON.stringify({ target: target.trim() }) });
      setResult(res);
      toast('success', 'Reconnaissance complete', `Resolved ${res.ips.length} IP(s) for ${res.target}.`);
    } catch (e: any) {
      toast('error', 'Reconnaissance failed', e?.detail ?? 'Target not authorized or unreachable');
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Reconnaissance"
        subtitle="Passive OSINT on authorized targets — DNS, HTTP, technology identification"
        actions={<Badge tone="green">Passive collection only</Badge>}
      />

      <Card className="mb-4" title="Authorized Targets" subtitle="Assessment is hard-restricted to this admin-managed list">
        <div className="flex flex-wrap items-center gap-2">
          {(targets?.targets ?? []).map((t: string) => (
            <button key={t} onClick={() => setTarget(t)}
              className={`rounded-lg border px-3 py-1.5 font-mono text-xs transition-colors ${
                target === t ? 'border-accent bg-accent/10 text-accent' : 'border-border bg-bg-secondary text-txt-secondary hover:border-txt-muted'}`}>
              {t}
            </button>
          ))}
          {targets?.targets?.length === 0 && (
            <p className="text-xs text-txt-secondary">
              No targets authorized. An administrator must add them in <Link to="/settings" className="text-accent hover:underline">Settings</Link>.
            </p>
          )}
        </div>
      </Card>

      <Card title="Run Reconnaissance">
        <div className="flex flex-col gap-3 sm:flex-row">
          <input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && !busy && run()}
            placeholder="authorized domain or host…"
            className="flex-1 rounded-lg border border-border bg-bg-secondary px-3 py-2 font-mono text-sm text-txt-primary placeholder:text-txt-muted outline-none focus:border-accent/70"
          />
          <Button icon={<Search size={14} />} loading={busy} disabled={!can('redteam: scan')} onClick={run}>
            Collect Intelligence
          </Button>
        </div>
        {!can('redteam: scan') && (
          <p className="mt-3 text-[11px] text-txt-muted">Your role does not permit security assessment (requires security engineer or administrator).</p>
        )}
      </Card>

      {result && (
        <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
          <Card title="DNS Records">
            {Object.keys(result.dns).length ? (
              <div className="space-y-2.5">
                {Object.entries(result.dns).map(([type, values]) => (
                  <div key={type}>
                    <Badge tone="accent">{type}</Badge>
                    <div className="mt-1 ml-1 space-y-0.5 border-l border-border/60 pl-3">
                      {values?.length ? values.map((v, i) => (
                        <Mono key={i} className="block truncate text-[11px]">{v}</Mono>
                      )) : <span className="text-[11px] text-txt-muted">no records</span>}
                    </div>
                  </div>
                ))}
              </div>
            ) : <EmptyState title="No DNS records returned" />}
          </Card>

          <div className="space-y-4">
            <Card title="IP Identification">
              {result.ips.length ? (
                <div className="space-y-1.5">
                  {result.ips.map((ip) => (
                    <div key={ip} className="flex items-center justify-between rounded-lg border border-border/60 bg-bg-secondary px-3 py-2">
                      <Mono className="text-[12px]">{ip}</Mono>
                      <Mono className="text-[10.5px] text-txt-muted">{result.reverse_dns[ip] ?? 'no reverse DNS'}</Mono>
                    </div>
                  ))}
                </div>
              ) : <EmptyState title="Target did not resolve" message={result.notes[0] ?? 'Unable to resolve hostname to an address.'} />}
            </Card>

            <Card title="HTTP Response">
              {result.http ? (
                <div className="space-y-1.5 text-xs">
                  <div className="flex justify-between"><span className="text-txt-secondary">Scheme</span><Mono>{result.http.scheme}</Mono></div>
                  <div className="flex justify-between"><span className="text-txt-secondary">Status</span>
                    <Badge tone={result.http.status_code! >= 400 ? 'red' : result.http.status_code! >= 300 ? 'amber' : 'green'}>{result.http.status_code}</Badge>
                  </div>
                  <div className="flex justify-between"><span className="text-txt-secondary">Server</span><Mono>{result.http.server ?? '—'}</Mono></div>
                  <div className="flex justify-between"><span className="text-txt-secondary">Content-Type</span><Mono className="max-w-[50%] truncate">{result.http.content_type ?? '—'}</Mono></div>
                  {result.http.redirect && <div className="flex justify-between"><span className="text-txt-secondary">Redirects to</span><Mono className="max-w-[50%] truncate">{result.http.redirect}</Mono></div>}
                  {result.http.title && <div className="flex justify-between"><span className="text-txt-secondary">Page title</span><span className="text-txt-primary">{result.http.title}</span></div>}
                </div>
              ) : <EmptyState title="No HTTP response" message="No web service responded on default ports." />}
            </Card>

            <Card title="Technologies Identified">
              {result.technologies.length ? (
                <div className="flex flex-wrap gap-2">
                  {result.technologies.map((t, i) => <Badge key={i} tone="neutral">{t}</Badge>)}
                </div>
              ) : <EmptyState title="No technology signals detected" />}
            </Card>

            {result.notes.length > 0 && (
              <Card title="Collection Notes">
                <ul className="space-y-1.5">
                  {result.notes.map((n, i) => (
                    <li key={i} className="flex items-start gap-2 text-xs text-txt-secondary">
                      <Globe2 size={12} className="mt-0.5 shrink-0 text-txt-muted" /> {n}
                    </li>
                  ))}
                </ul>
              </Card>
            )}
          </div>
        </div>
      )}
    </>
  );
}
