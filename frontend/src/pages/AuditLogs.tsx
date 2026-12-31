import { useCallback, useEffect, useState } from 'react';
import { api, qs } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { Badge, Card, EmptyState, Input, Mono, PageHeader, Select, SeverityBadge, useFormatting } from '../components/ui/primitives';
import { DataTable } from '../components/ui/DataTable';
import type { AuditLog } from '../api/types';
import type { Column } from '../components/ui/DataTable';

export default function AuditLogs() {
  const { can } = useAuth();
  const { fmtTime, fmtAgo } = useFormatting();
  const [data, setData] = useState<{ items: AuditLog[]; total: number }>({ items: [], total: 0 });
  const [actions, setActions] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [page, setPage] = useState(1);
  const [filters, setFilters] = useState({ q: '', action: '', user: '', severity: '' });
  const [selected, setSelected] = useState<AuditLog | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const d = await api(`/admin/audit-logs${qs({ ...filters, page, page_size: 25 })}`);
      setData({ items: d.items, total: d.total });
      setActions(d.actions ?? []);
    } finally {
      setLoading(false);
    }
  }, [filters, page]);

  useEffect(() => { load(); }, [load]);

  if (!can('admin: audit')) {
    return (
      <Card title="Access restricted">
        <EmptyState title="Administrator access required" message="The audit log is restricted to platform administrators by backend RBAC." />
      </Card>
    );
  }

  const columns: Column<AuditLog>[] = [
    { key: 'timestamp', header: 'Timestamp', render: (l) => <Mono className="text-[11px]">{fmtTime(l.timestamp)}</Mono> },
    { key: 'user_email', header: 'Actor', render: (l) => <Mono className="text-[11px]">{l.user_email}</Mono> },
    { key: 'action', header: 'Action', render: (l) => <Badge tone="accent">{l.action.replace(/_/g, ' ')}</Badge> },
    { key: 'resource', header: 'Resource', render: (l) => <Mono className="max-w-[200px] truncate text-[11px]">{l.resource || '—'}</Mono> },
    { key: 'severity', header: 'Severity', render: (l) => <SeverityBadge severity={l.severity} /> },
    {
      key: 'details', header: 'Details', sortable: false,
      render: (l) => (
        <button onClick={() => setSelected(l)} disabled={!l.details}
          className="text-xs text-accent disabled:text-txt-muted hover:underline">
          {l.details ? 'view' : '—'}
        </button>
      ),
    },
  ];

  return (
    <>
      <PageHeader
        title="Audit Logs"
        subtitle="Immutable record of every security-relevant platform action"
        actions={<Badge tone="accent">{data.total} total</Badge>}
      />

      <Card className="mb-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Input placeholder="Search user, resource…" value={filters.q}
            onChange={(e) => { setFilters({ ...filters, q: e.target.value }); setPage(1); }} />
          <Select value={filters.action} onChange={(e) => { setFilters({ ...filters, action: e.target.value }); setPage(1); }}>
            <option value="">All actions</option>
            {actions.map((a) => <option key={a} value={a}>{a.replace(/_/g, ' ')}</option>)}
          </Select>
          <Input placeholder="Filter by user email…" mono value={filters.user}
            onChange={(e) => { setFilters({ ...filters, user: e.target.value }); setPage(1); }} />
          <Select value={filters.severity} onChange={(e) => { setFilters({ ...filters, severity: e.target.value }); setPage(1); }}>
            <option value="">All severities</option>
            {['info', 'medium', 'high', 'critical'].map((s) => <option key={s} value={s}>{s}</option>)}
          </Select>
        </div>
      </Card>

      <Card>
        <DataTable
          rows={data.items} columns={columns} rowKey={(l) => l.id}
          loading={loading} page={page} total={data.total} onPageChange={setPage} dense
          empty={<EmptyState title="No audit records match" message="Every login, scan, incident update and settings change is recorded here." />}
        />
      </Card>

      {selected && (
        <div className="fixed inset-0 z-[90] flex items-center justify-center p-4">
          <div className="absolute inset-0 bg-bg/80 backdrop-blur-sm" onClick={() => setSelected(null)} />
          <div className="animate-slide-in relative max-h-[80vh] w-full max-w-xl overflow-y-auto surface-card">
            <header className="border-b border-border/60 px-5 py-3.5">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-txt-primary">{selected.action.replace(/_/g, ' ')}</h3>
                <Mono className="text-[10.5px] text-txt-muted">{fmtAgo(selected.timestamp)}</Mono>
              </div>
              <p className="mt-0.5 text-xs text-txt-secondary">{selected.user_email} · {selected.resource || 'no resource'}</p>
            </header>
            <pre className="p-5 font-mono text-[11.5px] leading-relaxed text-txt-secondary">
              {JSON.stringify(selected.details, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </>
  );
}
