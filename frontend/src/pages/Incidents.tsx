import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { FilePlus, Paperclip, Plus, StickyNote } from 'lucide-react';
import { api, qs } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Badge, Button, Card, EmptyState, Input, Modal, Mono, PageHeader, Select, SeverityBadge, StatusDot, TextArea, useFormatting } from '../components/ui/primitives';
import { DataTable } from '../components/ui/DataTable';
import type { Incident } from '../api/types';
import type { Column } from '../components/ui/DataTable';

const STATUSES = ['new', 'investigating', 'contained', 'resolved', 'closed'] as const;
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;

export default function Incidents() {
  const { can, user } = useAuth();
  const { toast } = useToast();
  const { fmtTime, fmtAgo } = useFormatting();
  const [data, setData] = useState<{ items: Incident[]; total: number }>({ items: [], total: 0 });
  const [users, setUsers] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [filters, setFilters] = useState({ q: '', status: '', severity: '' });
  const [page, setPage] = useState(1);
  const [createOpen, setCreateOpen] = useState(false);
  const [newInc, setNewInc] = useState({ title: '', severity: 'medium', description: '', source: 'manual' });
  const [selected, setSelected] = useState<Incident | null>(null);
  const [noteText, setNoteText] = useState('');
  const [busy, setBusy] = useState(false);
  const [evForm, setEvForm] = useState({ kind: 'log', ref: '', description: '' });

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setData(await api(`/incidents${qs({ ...filters, page, page_size: 20 })}`));
    } finally {
      setLoading(false);
    }
  }, [filters, page]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (can('admin: users')) api('/auth/users').then(setUsers).catch(() => {});
  }, [can]);

  const openIncident = async (id: number) => {
    try {
      setSelected(await api(`/incidents/${id}`));
    } catch { toast('error', 'Failed to load incident'); }
  };

  const createIncident = async () => {
    if (newInc.title.trim().length < 3) { toast('warning', 'Title too short'); return; }
    setBusy(true);
    try {
      const inc = await api('/incidents', { method: 'POST', body: JSON.stringify(newInc) });
      toast('success', 'Incident created', `${inc.incident_ref} — ${inc.title}`);
      setCreateOpen(false);
      setNewInc({ title: '', severity: 'medium', description: '', source: 'manual' });
      load();
    } catch (e: any) { toast('error', 'Creation failed', e?.detail); }
    finally { setBusy(false); }
  };

  const patchIncident = async (id: number, payload: Record<string, any>) => {
    try {
      const updated = await api(`/incidents/${id}`, { method: 'PATCH', body: JSON.stringify(payload) });
      if (selected?.id === id) setSelected(updated);
      toast('success', 'Incident updated', `${updated.incident_ref} → ${updated.status}`);
      load();
    } catch (e: any) { toast('error', 'Update failed', e?.detail); }
  };

  const addNote = async () => {
    if (!selected || !noteText.trim()) return;
    setBusy(true);
    try {
      await api(`/incidents/${selected.id}/notes`, { method: 'POST', body: JSON.stringify({ content: noteText }) });
      setNoteText('');
      await openIncident(selected.id);
      toast('success', 'Investigation note added');
    } catch (e: any) { toast('error', 'Failed to add note', e?.detail); }
    finally { setBusy(false); }
  };

  const addEvidence = async () => {
    if (!selected) return;
    setBusy(true);
    try {
      await api(`/incidents/${selected.id}/evidence`, {
        method: 'POST',
        body: JSON.stringify({ ...evForm, payload: { recorded_by: user?.email } }),
      });
      setEvForm({ kind: 'log', ref: '', description: '' });
      await openIncident(selected.id);
      toast('success', 'Evidence recorded');
    } catch (e: any) { toast('error', 'Failed to record evidence', e?.detail); }
    finally { setBusy(false); }
  };

  const columns: Column<Incident>[] = [
    { key: 'incident_ref', header: 'Ref', render: (i) => <Mono className="text-[11px]">{i.incident_ref}</Mono> },
    {
      key: 'title', header: 'Title', sortable: false,
      render: (i) => (
        <button onClick={() => openIncident(i.id)} className="text-left">
          <p className="text-[13px] font-medium text-txt-primary hover:text-accent">{i.title}</p>
          <p className="mt-0.5 text-[11px] text-txt-muted">{i.source} · {fmtAgo(i.detected_at)}</p>
        </button>
      ),
    },
    { key: 'severity', header: 'Severity', render: (i) => <SeverityBadge severity={i.severity} /> },
    { key: 'status', header: 'Status', render: (i) => <StatusDot status={i.status} /> },
    { key: 'assigned_to', header: 'Assignee', render: (i) => i.assignee_name ?? <span className="text-xs text-txt-muted">unassigned</span> },
    { key: 'updated_at', header: 'Updated', render: (i) => <Mono className="text-[11px]">{fmtAgo(i.updated_at)}</Mono> },
  ];

  return (
    <>
      <PageHeader
        title="Incident Management"
        subtitle="Investigate, assign, contain and resolve security incidents"
        actions={
          can('manage: incidents') && (
            <Button icon={<Plus size={14} />} onClick={() => setCreateOpen(true)}>New Incident</Button>
          )
        }
      />

      <Card className="mb-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <Input placeholder="Search title, description, ref…" value={filters.q}
            onChange={(e) => { setFilters({ ...filters, q: e.target.value }); setPage(1); }} />
          <Select value={filters.status} onChange={(e) => { setFilters({ ...filters, status: e.target.value }); setPage(1); }}>
            <option value="">All statuses</option>
            {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
          </Select>
          <Select value={filters.severity} onChange={(e) => { setFilters({ ...filters, severity: e.target.value }); setPage(1); }}>
            <option value="">All severities</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </Select>
        </div>
      </Card>

      <DataTable
        rows={data.items} columns={columns} rowKey={(i) => i.id}
        loading={loading} page={page} total={data.total} onPageChange={setPage}
        empty={<EmptyState title="No incidents match"
          message="Create incidents manually or let detection rules auto-raise them for critical findings." />}
      />

      {/* Create modal */}
      <Modal open={createOpen} onClose={() => setCreateOpen(false)} title="Create Security Incident">
        <div className="space-y-4">
          <Input label="Title" value={newInc.title} onChange={(e) => setNewInc({ ...newInc, title: e.target.value })}
            placeholder="Suspicious authentication pattern on edge gateway" />
          <div className="grid grid-cols-2 gap-4">
            <Select label="Severity" value={newInc.severity} onChange={(e) => setNewInc({ ...newInc, severity: e.target.value })}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </Select>
            <Select label="Source" value={newInc.source} onChange={(e) => setNewInc({ ...newInc, source: e.target.value })}>
              {['manual', 'detection', 'intel', 'automation', 'external'].map((s) => <option key={s} value={s}>{s}</option>)}
            </Select>
          </div>
          <label className="block">
            <span className="mb-1.5 block text-xs font-medium text-txt-secondary">Description</span>
            <TextArea rows={4} value={newInc.description}
              onChange={(e) => setNewInc({ ...newInc, description: e.target.value })}
              placeholder="What was observed, affected systems, initial assessment…" />
          </label>
          <div className="flex justify-end gap-2.5">
            <Button variant="ghost" onClick={() => setCreateOpen(false)}>Cancel</Button>
            <Button loading={busy} onClick={createIncident}>Create Incident</Button>
          </div>
        </div>
      </Modal>

      {/* Detail modal */}
      <Modal open={!!selected} onClose={() => setSelected(null)} title={selected ? `${selected.incident_ref} — ${selected.title}` : ''} wide>
        {selected && (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-2.5">
              <SeverityBadge severity={selected.severity} />
              <StatusDot status={selected.status} />
              <Badge tone="neutral">{selected.source}</Badge>
              <Mono className="ml-auto text-[10.5px] text-txt-muted">detected {fmtTime(selected.detected_at)}</Mono>
            </div>

            {selected.description && (
              <p className="whitespace-pre-wrap rounded-lg border border-border/60 bg-bg-secondary p-3.5 text-xs leading-relaxed text-txt-secondary">
                {selected.description}
              </p>
            )}

            {can('manage: incidents') && (
              <div className="grid grid-cols-1 gap-3 rounded-lg border border-border/60 bg-bg-secondary p-3.5 sm:grid-cols-3">
                <Select label="Status" value={selected.status}
                  onChange={(e) => patchIncident(selected.id, { status: e.target.value })}>
                  {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
                </Select>
                <Select label="Severity" value={selected.severity}
                  onChange={(e) => patchIncident(selected.id, { severity: e.target.value })}>
                  {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
                </Select>
                <Select label="Assign to" value={selected.assigned_to ?? ''}
                  onChange={(e) => patchIncident(selected.id, { assigned_to: e.target.value ? Number(e.target.value) : null })}>
                  <option value="">Unassigned</option>
                  {users.map((u: any) => (
                    <option key={u.id} value={u.id}>{u.name} ({u.role.replace('_', ' ')})</option>
                  ))}
                </Select>
              </div>
            )}

            {/* notes */}
            <div>
              <h4 className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-txt-secondary">
                <StickyNote size={13} /> Investigation Notes ({selected.notes?.length ?? 0})
              </h4>
              <div className="max-h-52 space-y-2 overflow-y-auto">
                {selected.notes?.map((n: any) => (
                  <div key={n.id} className="rounded-lg border border-border/60 bg-bg-secondary px-3.5 py-2.5">
                    <p className="text-[11px] text-txt-muted">{n.author} · {fmtAgo(n.created_at)}</p>
                    <p className="mt-1 whitespace-pre-wrap text-xs leading-relaxed text-txt-primary">{n.content}</p>
                  </div>
                ))}
                {(selected.notes?.length ?? 0) === 0 && <p className="py-2 text-xs text-txt-muted">No investigation notes yet.</p>}
              </div>
              {can('manage: incidents') && (
                <div className="mt-2.5 flex gap-2">
                  <TextArea rows={2} value={noteText} onChange={(e) => setNoteText(e.target.value)}
                    placeholder="Add investigation note — findings, actions taken, conclusions…" />
                  <Button size="sm" loading={busy} onClick={addNote}>Add</Button>
                </div>
              )}
            </div>

            {/* evidence */}
            <div>
              <h4 className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-txt-secondary">
                <Paperclip size={13} /> Evidence ({selected.evidence?.length ?? 0})
              </h4>
              <div className="space-y-2">
                {selected.evidence?.map((ev: any) => (
                  <div key={ev.id} className="flex items-start justify-between gap-3 rounded-lg border border-border/60 bg-bg-secondary px-3.5 py-2.5">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <Badge tone="accent">{ev.kind}</Badge>
                        {ev.ref && <Mono className="text-[10.5px]">ref {ev.ref}</Mono>}
                      </div>
                      <p className="mt-1 text-xs text-txt-secondary">{ev.description}</p>
                    </div>
                    <Mono className="text-[10px] text-txt-muted">{fmtAgo(ev.created_at)}</Mono>
                  </div>
                ))}
                {(selected.evidence?.length ?? 0) === 0 && <p className="py-1 text-xs text-txt-muted">No evidence recorded.</p>}
              </div>
              {can('manage: incidents') && (
                <div className="mt-2.5 grid grid-cols-[110px_90px_1fr_auto] gap-2">
                  <Select value={evForm.kind} onChange={(e) => setEvForm({ ...evForm, kind: e.target.value })}>
                    {['log', 'alert', 'scan', 'intel', 'file', 'note'].map((k) => <option key={k} value={k}>{k}</option>)}
                  </Select>
                  <Input mono placeholder="ref" value={evForm.ref} onChange={(e) => setEvForm({ ...evForm, ref: e.target.value })} />
                  <Input placeholder="Evidence description…" value={evForm.description}
                    onChange={(e) => setEvForm({ ...evForm, description: e.target.value })} />
                  <Button size="sm" loading={busy} icon={<FilePlus size={13} />} onClick={addEvidence}>Add</Button>
                </div>
              )}
            </div>
          </div>
        )}
      </Modal>
    </>
  );
}
