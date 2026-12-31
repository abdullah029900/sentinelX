import { useCallback, useEffect, useState } from 'react';
import { FilePlus2, Play } from 'lucide-react';
import { api, qs } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Badge, Button, Card, Input, Modal, Mono, PageHeader, Select, SeverityBadge, useFormatting } from '../components/ui/primitives';
import { DataTable } from '../components/ui/DataTable';
import type { SecurityEvent } from '../api/types';
import type { Column } from '../components/ui/DataTable';

const SAMPLE_LOG = `Dec 30 09:14:22 srv-web-01 sshd[2431]: Failed password for invalid user admin from 203.0.113.5 port 44212 ssh2
Dec 30 09:15:03 srv-web-01 sshd[2432]: Accepted password for jsmith from 10.10.3.44 port 51234 ssh2`;

export default function LogMonitoring() {
  const { can } = useAuth();
  const { toast } = useToast();
  const { fmtTime, fmtAgo } = useFormatting();
  const [data, setData] = useState<{ items: SecurityEvent[]; total: number; pages: number }>({ items: [], total: 0, pages: 1 });
  const [facets, setFacets] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [filters, setFilters] = useState({ q: '', severity: '', category: '', source: '', event_type: '' });
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState<{ key: string; dir: 'asc' | 'desc' }>({ key: 'timestamp', dir: 'desc' });
  const [ingestOpen, setIngestOpen] = useState(false);
  const [ingest, setIngest] = useState({ source: '', log_type: 'linux_auth', content: '' });
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const d = await api(`/events${qs({ ...filters, page, page_size: 25, order_by: sort.key, order_dir: sort.dir })}`);
      setData(d);
    } finally {
      setLoading(false);
    }
  }, [filters, page, sort]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => { api('/events/facets').then(setFacets).catch(() => {}); }, []);

  const submitIngest = async () => {
    if (!ingest.source.trim() || !ingest.content.trim()) {
      toast('warning', 'Missing fields', 'Provide a source name and log content.');
      return;
    }
    setBusy(true);
    try {
      const res = await api('/events/ingest', { method: 'POST', body: JSON.stringify(ingest) });
      toast('success', `${res.ingested} events ingested`,
        `Normalized ${res.by_severity.medium ?? 0} medium / ${res.by_severity.high ?? 0} high severity records.`);
      setIngestOpen(false);
      setIngest({ source: '', log_type: 'linux_auth', content: '' });
      load();
      api('/events/facets').then(setFacets).catch(() => {});
    } catch (e: any) {
      toast('error', 'Ingestion failed', e?.detail);
    } finally {
      setBusy(false);
    }
  };

  const markInvestigation = async (ev: SecurityEvent, investigation: string) => {
    try {
      await api(`/events/${ev.id}/investigation`, { method: 'PATCH', body: JSON.stringify({ investigation }) });
      toast('success', 'Event updated', `Marked as ${investigation}.`);
      load();
    } catch (e: any) {
      toast('error', 'Update failed', e?.detail);
    }
  };

  const columns: Column<SecurityEvent>[] = [
    {
      key: 'timestamp', header: 'Timestamp', sortable: true,
      render: (e) => <Mono className="text-[11px]">{fmtTime(e.timestamp)}</Mono>,
    },
    {
      key: 'source', header: 'Source', sortable: true,
      render: (e) => (
        <div>
          <p className="text-[12.5px] text-txt-primary">{e.source}</p>
          {e.source_ip && <Mono className="text-[10.5px]">{e.source_ip}</Mono>}
        </div>
      ),
    },
    { key: 'event_type', header: 'Event Type', sortable: true, render: (e) => <Badge tone="neutral">{e.event_type}</Badge> },
    { key: 'category', header: 'Category', render: (e) => <span className="text-xs text-txt-secondary">{e.category}</span> },
    { key: 'severity', header: 'Severity', sortable: true, render: (e) => <SeverityBadge severity={e.severity} /> },
    { key: 'description', header: 'Description', render: (e) => <span className="text-xs leading-relaxed text-txt-secondary">{e.description}</span> },
    {
      key: 'investigation', header: 'Investigation',
      render: (e) => (
        <select
          disabled={!can('ingest: logs')}
          value={e.investigation}
          onChange={(ev) => markInvestigation(e, ev.target.value)}
          className="rounded border border-border bg-bg-secondary px-1.5 py-1 text-[11px] text-txt-secondary outline-none focus:border-accent/60"
        >
          <option value="unassigned">unassigned</option>
          <option value="reviewing">reviewing</option>
          <option value="cleared">cleared</option>
        </select>
      ),
    },
  ];

  return (
    <>
      <PageHeader
        title="Log Monitoring"
        subtitle="Normalized event stream — search, filter, sort and triage"
        actions={
          can('ingest: logs') && (
            <Button icon={<FilePlus2 size={14} />} onClick={() => setIngestOpen(true)}>Ingest Logs</Button>
          )
        }
      />

      <Card className="mb-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-6">
          <div className="lg:col-span-2">
            <Input
              placeholder="Search descriptions, sources, IPs…" value={filters.q}
              onChange={(e) => { setFilters({ ...filters, q: e.target.value }); setPage(1); }}
            />
          </div>
          <Select value={filters.severity} onChange={(e) => { setFilters({ ...filters, severity: e.target.value }); setPage(1); }}>
            <option value="">All severities</option>
            {['critical', 'high', 'medium', 'low', 'info'].map((s) => <option key={s} value={s}>{s}</option>)}
          </Select>
          <Select value={filters.category} onChange={(e) => { setFilters({ ...filters, category: e.target.value }); setPage(1); }}>
            <option value="">All categories</option>
            {(facets?.categories ?? []).map((c: string) => <option key={c} value={c}>{c}</option>)}
          </Select>
          <Select value={filters.event_type} onChange={(e) => { setFilters({ ...filters, event_type: e.target.value }); setPage(1); }}>
            <option value="">All event types</option>
            {(facets?.event_types ?? []).map((t: string) => <option key={t} value={t}>{t}</option>)}
          </Select>
          <Select value={filters.source} onChange={(e) => { setFilters({ ...filters, source: e.target.value }); setPage(1); }}>
            <option value="">All sources</option>
            {(facets?.sources ?? []).map((s: string) => <option key={s} value={s}>{s}</option>)}
          </Select>
        </div>
      </Card>

      <DataTable
        rows={data.items} columns={columns} rowKey={(e) => e.id}
        loading={loading} page={page} pages={data.pages} total={data.total}
        onPageChange={setPage}
        initialSort={sort}
        onSort={(key, dir) => setSort({ key, dir })}
        empty={
          <div className="py-10 text-center">
            <p className="text-sm text-txt-primary">No events match the current filters</p>
            <p className="mt-1 text-xs text-txt-secondary">Ingest logs or clear filters — the SOC stream is database-backed.</p>
          </div>
        }
      />

      <p className="mt-3 text-[11px] text-txt-muted">
        Collector agents: <span className="font-mono">backend/monitoring/linux_auth_collector.py</span> (Linux auth) ·
        <span className="font-mono"> windows_event_reader.py</span> (Windows Security channel)
      </p>

      <Modal open={ingestOpen} onClose={() => setIngestOpen(false)} title="Ingest & Normalize Logs" wide>
        <p className="mb-4 text-xs leading-relaxed text-txt-secondary">
          Paste raw log lines — they are normalized into categorized, severity-tagged security events.
          Supported: Linux auth logs, Windows Event Log text (EventID lines), generic syslog, and JSON-lines.
        </p>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Input label="Source system name" placeholder="srv-web-01" mono
            value={ingest.source} onChange={(e) => setIngest({ ...ingest, source: e.target.value })} />
          <Select label="Log type" value={ingest.log_type}
            onChange={(e) => setIngest({ ...ingest, log_type: e.target.value })}>
            <option value="linux_auth">Linux authentication log</option>
            <option value="windows_event">Windows Event Log</option>
            <option value="syslog">Generic syslog</option>
            <option value="json">JSON lines</option>
            <option value="raw">Raw / auto-detect</option>
          </Select>
        </div>
        <div className="mt-4">
          <textarea
            placeholder={SAMPLE_LOG}
            value={ingest.content}
            onChange={(e) => setIngest({ ...ingest, content: e.target.value })}
            rows={10}
            className="w-full rounded-lg border border-border bg-bg-secondary px-3 py-2 font-mono text-[12px] text-txt-primary placeholder:text-txt-muted outline-none focus:border-accent/70"
          />
        </div>
        <div className="mt-4 flex justify-between">
          <Button variant="ghost" size="sm"
            onClick={() => setIngest({ ...ingest, content: SAMPLE_LOG, source: 'sample' })}>
            Load sample excerpt
          </Button>
          <Button loading={busy} icon={<Play size={14} />} onClick={submitIngest}>Ingest</Button>
        </div>
      </Modal>
    </>
  );
}
