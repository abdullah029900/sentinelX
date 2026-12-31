import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ExternalLink, Search, ShieldAlert } from 'lucide-react';
import { api, qs } from '../api/client';
import { useToast } from '../context/ToastContext';
import { Badge, Button, Card, EmptyState, Input, Mono, PageHeader, Select, Spinner } from '../components/ui/primitives';
import { DataTable } from '../components/ui/DataTable';
import type { ThreatIndicator } from '../api/types';
import type { Column } from '../components/ui/DataTable';

export default function ThreatIntel() {
  const { toast } = useToast();
  const [status, setStatus] = useState<any>(null);
  const [data, setData] = useState<{ items: ThreatIndicator[]; total: number }>({ items: [], total: 0 });
  const [filters, setFilters] = useState({ q: '', indicator_type: '', reputation: '' });
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setData(await api(`/intel/indicators${qs({ ...filters, page, page_size: 20 })}`));
    } finally {
      setLoading(false);
    }
  }, [filters, page]);

  useEffect(() => {
    api('/intel/status').then(setStatus).catch(() => {});
  }, []);
  useEffect(() => { load(); }, [load]);

  const columns: Column<ThreatIndicator>[] = [
    {
      key: 'indicator', header: 'Indicator',
      render: (i) => (
        <div>
          <Mono className="block max-w-[280px] truncate text-[12px] text-txt-primary">{i.indicator}</Mono>
          <span className="text-[10.5px] uppercase text-txt-muted">{i.indicator_type}</span>
        </div>
      ),
    },
    {
      key: 'reputation', header: 'Reputation',
      render: (i) => (
        <Badge tone={i.reputation === 'malicious' ? 'red' : i.reputation.includes('suspicious') ? 'amber' : i.reputation === 'clean' ? 'green' : 'neutral'}>
          {i.reputation}
        </Badge>
      ),
    },
    {
      key: 'risk_score', header: 'Risk', sortable: true,
      render: (i) => (
        <div className="flex items-center gap-2">
          <div className="h-1.5 w-14 overflow-hidden rounded-full bg-border">
            <div className={`h-full ${i.risk_score >= 70 ? 'bg-critical' : i.risk_score >= 40 ? 'bg-warning' : 'bg-secondary'}`}
              style={{ width: `${Math.min(i.risk_score, 100)}%` }} />
          </div>
          <Mono className="tabular text-[11px]">{Math.round(i.risk_score)}</Mono>
        </div>
      ),
    },
    { key: 'source', header: 'Source', render: (i) => <Badge tone={i.source.includes('local') ? 'neutral' : 'accent'}>{i.source}</Badge> },
  ];

  return (
    <>
      <PageHeader
        title="Threat Intelligence Center"
        subtitle="Indicator investigation — provider intelligence and local risk assessment, clearly separated"
        actions={
          <Link to="/investigate">
            <Button icon={<Search size={14} />}>Investigate Indicator</Button>
          </Link>
        }
      />

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Card title="VirusTotal" subtitle="Third-party reputation provider">
          {status?.virustotal?.configured ? (
            <div className="flex items-center justify-between">
              <Badge tone="green">Configured</Badge>
              <Mono className="text-[11px]">key {status.virustotal.key_preview || 'env'}</Mono>
              <a href="https://www.virustotal.com" target="_blank" rel="noreferrer" className="text-txt-muted hover:text-accent">
                <ExternalLink size={13} />
              </a>
            </div>
          ) : (
            <div className="text-xs">
              <Badge tone="amber">Not configured</Badge>
              <p className="mt-2 leading-relaxed text-txt-secondary">
                Set <span className="font-mono text-accent">VIRUSTOTAL_API_KEY</span> in <span className="font-mono">.env</span> or
                Settings → Integrations. Until then, lookups return a clear "not configured" status — never fabricated results.
              </p>
            </div>
          )}
        </Card>
        <Card title="AbuseIPDB" subtitle="IP reputation provider">
          {status?.abuseipdb?.configured ? (
            <div className="flex items-center justify-between">
              <Badge tone="green">Configured</Badge>
              <Mono className="text-[11px]">key {status.abuseipdb.key_preview || 'env'}</Mono>
              <a href="https://www.abuseipdb.com" target="_blank" rel="noreferrer" className="text-txt-muted hover:text-accent">
                <ExternalLink size={13} />
              </a>
            </div>
          ) : (
            <div className="text-xs">
              <Badge tone="amber">Not configured</Badge>
              <p className="mt-2 leading-relaxed text-txt-secondary">
                Set <span className="font-mono text-accent">ABUSEIPDB_API_KEY</span> to enable IP reputation lookups.
                Unconfigured integrations report their real status only.
              </p>
            </div>
          )}
        </Card>
      </div>

      <Card className="mt-4" title="Indicator Registry" subtitle="All investigated / locally-flagged indicators"
        actions={
          <div className="flex gap-2">
            <Select value={filters.indicator_type} onChange={(e) => { setFilters({ ...filters, indicator_type: e.target.value }); setPage(1); }}>
              <option value="">All types</option>
              {['ipv4', 'domain', 'url', 'hash'].map((t) => <option key={t} value={t}>{t}</option>)}
            </Select>
            <Select value={filters.reputation} onChange={(e) => { setFilters({ ...filters, reputation: e.target.value }); setPage(1); }}>
              <option value="">All reputations</option>
              {['malicious', 'suspicious', 'clean', 'unknown'].map((r) => <option key={r} value={r}>{r}</option>)}
            </Select>
          </div>
        }>
        <div className="mb-3">
          <Input placeholder="Search indicators…" value={filters.q}
            onChange={(e) => { setFilters({ ...filters, q: e.target.value }); setPage(1); }} />
        </div>
        <DataTable
          rows={data.items} columns={columns} rowKey={(i) => i.id}
          loading={loading} page={page} total={data.total} onPageChange={setPage}
          empty={<EmptyState title="No indicators recorded" message="Investigate an IP, domain, URL or hash to build the registry." />}
        />
        <p className="mt-3 border-t border-border/60 pt-3 text-[11px] leading-relaxed text-txt-muted">
          <ShieldAlert size={11} className="mr-1 inline" />
          Sources labelled <span className="font-mono">local-analysis</span> are SentinelX-generated heuristics from event data —
          not external intelligence. Provider rows are verbatim third-party results.
        </p>
      </Card>
    </>
  );
}
