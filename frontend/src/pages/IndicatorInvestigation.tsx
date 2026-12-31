import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Crosshair, Search } from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Badge, Button, Card, EmptyState, Input, Mono, PageHeader, Select, Spinner } from '../components/ui/primitives';
import type { LookupResponse } from '../api/types';

const EXAMPLES = [
  { label: 'IPv4', value: '203.0.113.5' },
  { label: 'Domain', value: 'example.com' },
  { label: 'SHA-256', value: '44d88612fea8a0f19de8f1e7' + '8a8b4a6e1e6b8f0c9a2b3c4d5e6f7a8b9c0d1e2f3' },
  { label: 'URL', value: 'https://example.com/path' },
];

export default function IndicatorInvestigation() {
  const { can } = useAuth();
  const { toast } = useToast();
  const [value, setValue] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<LookupResponse | null>(null);
  const [verdict, setVerdict] = useState({ verdict: 'suspicious', confidence: 'medium', notes: '' });
  const [investigations, setInvestigations] = useState<any[]>([]);

  const lookup = async () => {
    if (!value.trim()) { toast('warning', 'Enter an indicator first'); return; }
    setBusy(true);
    setResult(null);
    try {
      const res = await api<LookupResponse>('/intel/lookup', {
        method: 'POST', body: JSON.stringify({ value: value.trim(), note: note.trim() || undefined }),
      });
      setResult(res);
      const rep = res.overall_reputation ?? 'unknown';
      toast(rep === 'malicious' ? 'error' : rep.includes('suspicious') ? 'warning' : 'info',
        `Verdict: ${rep}`,
        res.sources_note.slice(0, 120));
      await loadInvestigations(res.indicator.id);
    } catch (e: any) {
      toast('error', 'Lookup failed', e?.detail ?? 'Not a recognized indicator type');
    } finally {
      setBusy(false);
    }
  };

  const loadInvestigations = async (id: number) => {
    try {
      const d = await api(`/intel/indicators/${id}`);
      setInvestigations(d.investigations ?? []);
    } catch { setInvestigations([]); }
  };

  const submitVerdict = async () => {
    if (!result) return;
    try {
      await api(`/intel/indicators/${result.indicator.id}/investigation`, {
        method: 'POST', body: JSON.stringify(verdict),
      });
      toast('success', 'Analyst verdict recorded', `${result.indicator.indicator} → ${verdict.verdict}`);
      await loadInvestigations(result.indicator.id);
      setVerdict({ verdict: 'suspicious', confidence: 'medium', notes: '' });
    } catch (e: any) {
      toast('error', 'Failed to record verdict', e?.detail);
    }
  };

  const ProviderCard = ({ title, data, docs }: { title: string; data: any; docs: string }) => (
    <Card title={title} subtitle="Third-party intelligence">
      {data?.status === 'ok' ? (
        <div className="space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <Badge tone={data.reputation === 'malicious' ? 'red' : data.reputation === 'suspicious' ? 'amber' : 'green'}>
              {data.reputation}
            </Badge>
            {data.detection_ratio && <Mono className="text-[11px]">detections: {data.detection_ratio}</Mono>}
            {data.abuse_confidence_score !== undefined && <Mono className="text-[11px]">confidence: {data.abuse_confidence_score}%</Mono>}
          </div>
          {data.total_reports !== undefined && <div className="flex justify-between"><span className="text-txt-secondary">Reports</span><Mono>{data.total_reports}</Mono></div>}
          {data.usage_type && <div className="flex justify-between"><span className="text-txt-secondary">Usage type</span><Mono className="max-w-[60%] truncate">{data.usage_type}</Mono></div>}
          {data.country_code && <div className="flex justify-between"><span className="text-txt-secondary">Country</span><Mono>{data.country_code}</Mono></div>}
          {data.is_tor !== undefined && <div className="flex justify-between"><span className="text-txt-secondary">Tor exit node</span><Mono>{String(data.is_tor)}</Mono></div>}
        </div>
      ) : (
        <div className="text-xs">
          <Badge tone={data?.status === 'not_configured' ? 'amber' : 'neutral'}>{data?.status ?? 'n/a'}</Badge>
          <p className="mt-2 leading-relaxed text-txt-secondary">{data?.message ?? 'No provider data available.'}</p>
          {data?.status === 'not_configured' && (
            <p className="mt-1.5 text-[11px] text-txt-muted">
              Configure at Settings → Integrations or see <span className="font-mono text-accent">docs/setup.md</span> — {docs}.
            </p>
          )}
        </div>
      )}
    </Card>
  );

  return (
    <>
      <PageHeader
        title="Indicator Investigation"
        subtitle="Investigate IPv4 addresses, domains, URLs and file hashes"
        actions={<Link to="/intel"><Button variant="outline">Intelligence Center</Button></Link>}
      />

      <Card title="Search Indicator" subtitle="Verbatim provider results + clearly-labelled local risk assessment">
        <div className="flex flex-col gap-3 lg:flex-row">
          <div className="flex-1">
            <Input mono placeholder="203.0.113.5 · example.com · https://… · sha256 hash" value={value}
              onChange={(e) => setValue(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && !busy && lookup()} />
          </div>
          <Button icon={<Crosshair size={14} />} loading={busy} disabled={!can('intel: lookup')} onClick={lookup}>
            Investigate
          </Button>
        </div>
        <div className="mt-2.5 flex flex-wrap gap-2">
          {EXAMPLES.map((ex) => (
            <button key={ex.value} onClick={() => setValue(ex.value)}
              className="rounded-md border border-border/70 bg-bg-secondary px-2 py-1 text-[10.5px] text-txt-muted hover:border-txt-muted hover:text-txt-secondary">
              {ex.label}: <span className="font-mono">{ex.value.slice(0, 18)}{ex.value.length > 18 ? '…' : ''}</span>
            </button>
          ))}
        </div>
        {can('intel: lookup') && (
          <div className="mt-3">
            <Input label="Analyst note (optional, recorded with the lookup)" placeholder="Context for this investigation…"
              value={note} onChange={(e) => setNote(e.target.value)} />
          </div>
        )}
      </Card>

      {busy && <div className="mt-6"><Spinner label="Querying providers and local telemetry…" /></div>}

      {result && (
        <>
          {/* verdict banner */}
          <Card className="mt-4" title="Overall Assessment">
            <div className="flex flex-wrap items-center gap-3">
              <Badge tone={result.overall_reputation === 'malicious' ? 'red' : result.overall_reputation?.includes('suspicious') ? 'amber' : 'neutral'}>
                {result.overall_reputation ?? 'unknown'}
              </Badge>
              <Mono className="text-[12px]">{result.indicator.indicator}</Mono>
              <Badge tone="neutral">{result.indicator.indicator_type}</Badge>
              <div className="ml-auto flex items-center gap-2">
                <span className="text-xs text-txt-secondary">local risk</span>
                <div className="h-1.5 w-20 overflow-hidden rounded-full bg-border">
                  <div className={`h-full ${result.local_risk.risk_score >= 70 ? 'bg-critical' : result.local_risk.risk_score >= 40 ? 'bg-warning' : 'bg-secondary'}`}
                    style={{ width: `${Math.min(result.local_risk.risk_score, 100)}%` }} />
                </div>
                <Mono className="tabular">{result.local_risk.risk_score}</Mono>
              </div>
            </div>
            <p className="mt-3 border-t border-border/60 pt-3 text-[11px] leading-relaxed text-txt-muted">{result.sources_note}</p>
          </Card>

          <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-3">
            <ProviderCard title="VirusTotal" data={result.virustotal} docs="virustotal.com/api-key" />
            <ProviderCard title="AbuseIPDB" data={result.abuseipdb} docs="abuseipdb.com/account/api" />
            <Card title="Local Risk Assessment" subtitle="SentinelX-generated heuristic">
              <div className="space-y-1.5 text-xs">
                <div className="flex justify-between"><span className="text-txt-secondary">Score</span><Mono>{result.local_risk.risk_score}/100</Mono></div>
                <div className="flex justify-between"><span className="text-txt-secondary">Reputation</span><Badge tone="neutral">{result.local_risk.reputation}</Badge></div>
              </div>
              {result.local_risk.signals.length > 0 && (
                <ul className="mt-3 space-y-1 border-t border-border/60 pt-3">
                  {result.local_risk.signals.map((s, i) => (
                    <li key={i} className="flex items-start gap-2 text-[11px] text-txt-secondary">
                      <Search size={11} className="mt-0.5 shrink-0 text-txt-muted" />{s}
                    </li>
                  ))}
                </ul>
              )}
              <p className="mt-3 text-[10.5px] leading-relaxed text-txt-muted">{result.local_risk.method}</p>
            </Card>
          </div>

          {/* analyst verdict */}
          <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
            <Card title="Record Analyst Verdict">
              <div className="grid grid-cols-2 gap-3">
                <Select label="Verdict" value={verdict.verdict} onChange={(e) => setVerdict({ ...verdict, verdict: e.target.value })}>
                  {['malicious', 'suspicious', 'clean', 'unknown'].map((v) => <option key={v} value={v}>{v}</option>)}
                </Select>
                <Select label="Confidence" value={verdict.confidence} onChange={(e) => setVerdict({ ...verdict, confidence: e.target.value })}>
                  {['low', 'medium', 'high'].map((c) => <option key={c} value={c}>{c}</option>)}
                </Select>
              </div>
              <div className="mt-3">
                <Input label="Notes" placeholder="Investigation reasoning, corroborating evidence…"
                  value={verdict.notes} onChange={(e) => setVerdict({ ...verdict, notes: e.target.value })} />
              </div>
              <Button size="sm" className="mt-3" onClick={submitVerdict}>Record Verdict</Button>
            </Card>

            <Card title={`Investigation History (${investigations.length})`}>
              {investigations.length ? (
                <div className="max-h-64 space-y-2 overflow-y-auto">
                  {investigations.map((inv: any) => (
                    <div key={inv.id} className="rounded-lg border border-border/60 bg-bg-secondary px-3.5 py-2.5">
                      <div className="flex items-center justify-between">
                        <Badge tone={inv.verdict === 'malicious' ? 'red' : inv.verdict === 'suspicious' ? 'amber' : inv.verdict === 'clean' ? 'green' : 'neutral'}>
                          {inv.verdict} · {inv.confidence}
                        </Badge>
                        <Mono className="text-[10px] text-txt-muted">{inv.analyst}</Mono>
                      </div>
                      {inv.notes && <p className="mt-1 text-[11px] text-txt-secondary">{inv.notes}</p>}
                    </div>
                  ))}
                </div>
              ) : <EmptyState title="No recorded verdicts yet" message="Your analyst verdicts and notes appear here." />}
            </Card>
          </div>
        </>
      )}
    </>
  );
}
