import { useCallback, useEffect, useState } from 'react';
import { api, qs } from '../api/client';
import { Badge, Card, EmptyState, Mono, PageHeader, Select, Spinner, StatusDot, useFormatting } from '../components/ui/primitives';
import { DataTable } from '../components/ui/DataTable';
import type { AutomationRun } from '../api/types';
import type { Column } from '../components/ui/DataTable';

export default function AutomationHistory() {
  const { fmtTime, fmtAgo } = useFormatting();
  const [data, setData] = useState<{ items: AutomationRun[]; total: number }>({ items: [], total: 0 });
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<AutomationRun | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setData(await api(`/automation/history/all${qs({ status: status || undefined, page, page_size: 25 })}`));
    } finally {
      setLoading(false);
    }
  }, [status, page]);

  useEffect(() => { load(); }, [load]);

  const columns: Column<AutomationRun>[] = [
    { key: 'started_at', header: 'Started', render: (r) => (
      <div>
        <Mono className="text-[11px]">{fmtTime(r.started_at)}</Mono>
        <p className="text-[10px] text-txt-muted">{fmtAgo(r.started_at)}</p>
      </div>
    ) },
    { key: 'task_name', header: 'Workflow', render: (r) => (
      <div>
        <p className="text-[12.5px] text-txt-primary">{r.task_name ?? `#${r.task_id}`}</p>
        <p className="text-[10.5px] text-txt-muted">{r.trigger} · {(r.triggered_by ?? 'unknown').split('@')[0]}</p>
      </div>
    ) },
    { key: 'status', header: 'Status', render: (r) => <StatusDot status={r.status} /> },
    { key: 'execution_time', header: 'Duration', render: (r) => <Mono className="tabular text-[11px]">{r.execution_time?.toFixed(2)}s</Mono> },
    {
      key: 'result', header: 'Result', sortable: false,
      render: (r) => (
        <button onClick={() => setSelected(r)} disabled={!r.result && !r.error}
          className="text-xs text-accent disabled:text-txt-muted hover:underline">
          {r.error ? 'view error' : r.result ? 'view output' : '—'}
        </button>
      ),
    },
  ];

  return (
    <>
      <PageHeader
        title="Automation Execution History"
        subtitle="Every workflow execution — status, duration, structured output"
        actions={
          <Select value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
            <option value="">All statuses</option>
            {['success', 'error', 'failed', 'running'].map((s) => <option key={s} value={s}>{s}</option>)}
          </Select>
        }
      />

      <Card>
        <DataTable
          rows={data.items} columns={columns} rowKey={(r) => r.id}
          loading={loading} page={page} total={data.total} onPageChange={setPage}
          empty={<EmptyState title="No executions recorded" message="Run workflows from the Automation Center." />}
        />
      </Card>

      {selected && (
        <div className="fixed inset-0 z-[90] flex items-center justify-center p-4">
          <div className="absolute inset-0 bg-bg/80 backdrop-blur-sm" onClick={() => setSelected(null)} />
          <div className="animate-slide-in relative max-h-[86vh] w-full max-w-2xl overflow-y-auto surface-card">
            <header className="flex items-center justify-between border-b border-border/60 px-5 py-3.5">
              <div>
                <h3 className="text-sm font-semibold text-txt-primary">{selected.task_name ?? `Run #${selected.id}`}</h3>
                <Mono className="text-[10.5px] text-txt-muted">{fmtTime(selected.started_at)} · {selected.execution_time?.toFixed(2)}s</Mono>
              </div>
              <Badge tone={selected.status === 'success' ? 'green' : 'red'}>{selected.status}</Badge>
            </header>
            <div className="p-5">
              {selected.error ? (
                <pre className="overflow-auto rounded-lg border border-critical/40 bg-critical/10 p-4 font-mono text-[12px] text-critical">{selected.error}</pre>
              ) : (
                <pre className="overflow-auto rounded-lg border border-border bg-bg-secondary p-4 font-mono text-[11.5px] leading-relaxed text-txt-secondary">
                  {JSON.stringify(selected.result?.output ?? selected.result, null, 2)}
                </pre>
              )}
            </div>
          </div>
        </div>
      )}
    </>
  );
}
