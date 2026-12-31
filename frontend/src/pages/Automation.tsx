import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Bot, History, Play, Settings2 } from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Badge, Button, Card, EmptyState, Input, Modal, Mono, PageHeader, StatusDot, useFormatting } from '../components/ui/primitives';
import type { AutomationRun, AutomationTask } from '../api/types';

const CATEGORY_TONES: Record<string, 'accent' | 'green' | 'amber' | 'neutral'> = {
  detection: 'amber', threat_intelligence: 'accent', monitoring: 'green',
  analysis: 'accent', audit: 'neutral', reporting: 'green',
};

export default function Automation() {
  const { can } = useAuth();
  const { toast } = useToast();
  const { fmtAgo } = useFormatting();
  const [tasks, setTasks] = useState<AutomationTask[]>([]);
  const [history, setHistory] = useState<Record<number, AutomationRun[]>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [selected, setSelected] = useState<AutomationTask | null>(null);
  const [output, setOutput] = useState<AutomationRun | null>(null);

  const load = useCallback(async () => {
    const d = await api('/automation');
    setTasks(d.tasks ?? []);
    const h: Record<number, AutomationRun[]> = {};
    await Promise.all((d.tasks ?? []).map(async (t: AutomationTask) => {
      try { h[t.id] = await api(`/automation/${t.key}/history?limit=3`); } catch { h[t.id] = []; }
    }));
    setHistory(h);
  }, []);

  useEffect(() => { load().catch(() => {}); }, [load]);

  const runTask = async (task: AutomationTask) => {
    setBusy(task.key);
    try {
      const run = await api<AutomationRun>(`/automation/${task.key}/run`, { method: 'POST' });
      if (run.status === 'success') {
        toast('success', `${task.name} completed`, `Executed in ${run.execution_time.toFixed(2)}s — view output for details.`);
        setOutput(run);
      } else {
        toast('error', `${task.name} failed`, run.error ?? 'See execution history.');
      }
      load();
    } catch (e: any) {
      toast('error', 'Run failed', e?.detail);
    } finally {
      setBusy(null);
    }
  };

  const updateConfig = async () => {
    if (!selected) return;
    try {
      await api(`/automation/${selected.key}/config`, {
        method: 'PUT', body: JSON.stringify({ config: selected.config ?? {} }),
      });
      toast('success', 'Configuration saved', `${selected.name} input configuration updated.`);
      load();
    } catch (e: any) {
      toast('error', 'Save failed', e?.detail);
    }
  };

  return (
    <>
      <PageHeader
        title="Security Automation Center"
        subtitle="Predefined, validated security workflows — no arbitrary command execution"
        actions={
          <Link to="/automation/history">
            <Button variant="outline" icon={<History size={14} />}>Execution History</Button>
          </Link>
        }
      />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {tasks.map((t) => (
          <Card key={t.key}
            title={t.name}
            subtitle={`Workflow: ${t.key}`}
            actions={
              <div className="flex items-center gap-2">
                <StatusDot status={t.last_status} />
                {can('automation: config') && (
                  <button onClick={() => setSelected(t)} className="text-txt-muted hover:text-accent" title="Configure inputs">
                    <Settings2 size={14} />
                  </button>
                )}
              </div>
            }
          >
            <p className="text-xs leading-relaxed text-txt-secondary">{t.description}</p>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <Badge tone={CATEGORY_TONES[t.category] ?? 'neutral'}>{t.category}</Badge>
              <Badge tone="neutral">min role: {t.min_role.replace('_', ' ')}</Badge>
              {Object.entries(t.config ?? {}).slice(0, 3).map(([k, v]) => (
                <Mono key={k} className="rounded border border-border/60 px-1.5 py-0.5 text-[10px]">
                  {k}={String(v)}
                </Mono>
              ))}
            </div>

            <div className="mt-4 flex items-center justify-between">
              <Button size="sm" icon={<Play size={13} />} loading={busy === t.key}
                disabled={!can('automation: run')}
                onClick={() => runTask(t)}>
                Run Workflow
              </Button>
              <Mono className="text-[10px] text-txt-muted">
                {history[t.id]?.length ? `last: ${fmtAgo(history[t.id][0].started_at)}` : 'never run'}
              </Mono>
            </div>

            {history[t.id]?.length > 0 && (
              <div className="mt-3 border-t border-border/60 pt-3">
                <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-txt-muted">Recent runs</p>
                <div className="space-y-1">
                  {history[t.id].slice(0, 3).map((r) => (
                    <div key={r.id} className="flex items-center justify-between">
                      <Mono className="text-[10.5px] text-txt-muted">{fmtAgo(r.started_at)} · {r.execution_time.toFixed(2)}s</Mono>
                      <div className="flex items-center gap-2">
                        {r.error && <span className="max-w-[220px] truncate text-[10px] text-critical">{r.error}</span>}
                        <StatusDot status={r.status} />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </Card>
        ))}
        {tasks.length === 0 && <Card><EmptyState title="No automation workflows" message="The catalog seeds itself on startup." /></Card>}
      </div>

      <Card className="mt-4" title="Output Viewer" subtitle="Structured result of the latest executed workflow">
        {output?.result?.output ? (
          <div>
            <div className="mb-2 flex items-center gap-2">
              <StatusDot status={output.status} />
              <Mono className="text-[11px]">run #{output.id} · {output.execution_time.toFixed(2)}s · {output.triggered_by}</Mono>
            </div>
            <pre className="max-h-96 overflow-auto rounded-lg border border-border bg-bg-secondary p-4 font-mono text-[11.5px] leading-relaxed text-txt-secondary">
              {JSON.stringify(output.result.output, null, 2)}
            </pre>
          </div>
        ) : (
          <EmptyState
            title="No output yet"
            message="Run a workflow to inspect its structured output here. Only predefined, validated operations are executed — never arbitrary shell commands."
          />
        )}
      </Card>

      {/* config modal */}
      <Modal open={!!selected} onClose={() => setSelected(null)} title={selected ? `Configure — ${selected.name}` : ''}>
        {selected && (
          <div className="space-y-4">
            <p className="text-xs leading-relaxed text-txt-secondary">{selected.description}</p>
            {Object.keys(selected.config ?? {}).length === 0 && (
              <p className="text-xs text-txt-muted">This workflow has no configurable inputs.</p>
            )}
            {Object.entries(selected.config ?? {}).map(([key, val]) => (
              <Input
                key={key}
                label={key.replace(/_/g, ' ')}
                mono
                value={String(val)}
                onChange={(e) => {
                  const num = Number(val);
                  const parsed = typeof val === 'number' ? Number(e.target.value) || 0 : e.target.value;
                  setSelected({ ...selected, config: { ...selected.config, [key]: parsed } });
                }}
              />
            ))}
            <div className="flex justify-end">
              <Button onClick={updateConfig}>Save Configuration</Button>
            </div>
          </div>
        )}
      </Modal>
    </>
  );
}
