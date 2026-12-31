import { useCallback, useEffect, useState } from 'react';
import { FileCheck2, History, ScanSearch } from 'lucide-react';
import { api, qs } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Badge, Button, Card, EmptyState, Mono, PageHeader, Select, StatCard, useFormatting } from '../components/ui/primitives';
import { DataTable } from '../components/ui/DataTable';
import type { FimRecord } from '../api/types';
import type { Column } from '../components/ui/DataTable';

export default function FileIntegrity() {
  const { can } = useAuth();
  const { toast } = useToast();
  const { fmtTime, fmtAgo } = useFormatting();
  const [config, setConfig] = useState<any>(null);
  const [stats, setStats] = useState<any>(null);
  const [records, setRecords] = useState<{ items: FimRecord[]; total: number }>({ items: [], total: 0 });
  const [changeFilter, setChangeFilter] = useState('');
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState('');
  const [newDirs, setNewDirs] = useState('');
  const [lastVerify, setLastVerify] = useState<any>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [c, s, r] = await Promise.all([
        api('/fim/config'),
        api('/fim/stats'),
        api(`/fim/records${qs({ change_type: changeFilter || undefined, page, page_size: 20 })}`),
      ]);
      setConfig(c); setStats(s); setRecords(r);
    } finally {
      setLoading(false);
    }
  }, [changeFilter, page]);

  useEffect(() => { load(); }, [load]);

  const runBaseline = async () => {
    setBusy('baseline');
    try {
      const res = await api('/fim/baseline', { method: 'POST' });
      if (res.error) toast('warning', 'Baseline not created', res.error);
      else { toast('success', 'Baseline captured', `${res.baseline_files} files hashed across ${res.directory_count} directories.`); load(); }
    } catch (e: any) { toast('error', 'Failed', e?.detail); }
    finally { setBusy(''); }
  };

  const runVerify = async () => {
    setBusy('verify');
    try {
      const res = await api('/fim/verify', { method: 'POST' });
      if (res.error) { toast('warning', 'Verification skipped', res.error); }
      else {
        setLastVerify(res);
        const changes = res.modified + res.created + res.deleted + res.restored;
        toast(changes ? 'warning' : 'success',
          changes ? `${changes} integrity change(s) detected` : 'Integrity verified — no changes',
          `${res.modified} modified · ${res.created} created · ${res.deleted} deleted · ${res.unchanged} unchanged`);
        load();
      }
    } catch (e: any) { toast('error', 'Failed', e?.detail); }
    finally { setBusy(''); }
  };

  const saveDirs = async () => {
    const dirs = newDirs.split('\n').map((d) => d.trim()).filter(Boolean);
    if (!dirs.length) { toast('warning', 'Nothing to save', 'Enter at least one directory path.'); return; }
    setBusy('dirs');
    try {
      const res = await api('/fim/config', { method: 'PUT', body: JSON.stringify({ directories: dirs }) });
      if (res.warning) toast('warning', 'Saved with warnings', res.warning);
      else toast('success', 'Watch directories updated', `${dirs.length} path(s) configured.`);
      setNewDirs('');
      load();
    } catch (e: any) { toast('error', 'Save failed', e?.detail); }
    finally { setBusy(''); }
  };

  const columns: Column<FimRecord>[] = [
    { key: 'timestamp', header: 'Timestamp', render: (r) => <Mono className="text-[11px]">{fmtTime(r.timestamp)}</Mono> },
    {
      key: 'change_type', header: 'Change',
      render: (r) => (
        <Badge tone={r.change_type === 'modified' ? 'amber' : r.change_type === 'deleted' ? 'red' : r.change_type === 'created' ? 'accent' : 'neutral'}>
          {r.change_type}
        </Badge>
      ),
    },
    { key: 'file_path', header: 'File Path', render: (r) => <Mono className="max-w-md truncate text-[11px]">{r.file_path}</Mono> },
    {
      key: 'sha256_hash', header: 'SHA-256', render: (r) => (
        <div className="flex flex-col">
          <Mono className="text-[10.5px]">{r.sha256_hash ? `${r.sha256_hash.slice(0, 16)}…` : '—'}</Mono>
          {r.prev_hash && <Mono className="text-[9.5px] text-txt-muted">prev {r.prev_hash.slice(0, 12)}…</Mono>}
        </div>
      ),
    },
    { key: 'size_bytes', header: 'Size', render: (r) => <Mono className="text-[10.5px]">{r.size_bytes ? `${(r.size_bytes / 1024).toFixed(1)}K` : '—'}</Mono> },
  ];

  const by = stats?.by_change_type ?? {};

  return (
    <>
      <PageHeader
        title="File Integrity Monitoring"
        subtitle="SHA-256 baseline & verification over watched directories"
        actions={
          <>
            {can('fim: manage') && (
              <Button variant="outline" icon={<History size={14} />} loading={busy === 'baseline'} onClick={runBaseline}>
                Create Baseline
              </Button>
            )}
            <Button icon={<ScanSearch size={14} />} loading={busy === 'verify'} onClick={runVerify}>
              Verify Integrity
            </Button>
          </>
        }
      />

      <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        <StatCard label="Baseline Files" value={by.baseline ?? 0} tone="accent" />
        <StatCard label="Modifications" value={by.modified ?? 0} tone="amber" icon={<FileCheck2 size={18} />} />
        <StatCard label="New Files" value={by.created ?? 0} tone="green" />
        <StatCard label="Deletions" value={by.deleted ?? 0} tone="red" />
      </div>

      {lastVerify && (
        <Card className="mt-4" title="Verification Result">
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-5">
            <div><p className="text-lg font-semibold text-warning">{lastVerify.modified}</p><p className="text-[11px] text-txt-muted">modified</p></div>
            <div><p className="text-lg font-semibold text-accent">{lastVerify.created}</p><p className="text-[11px] text-txt-muted">created</p></div>
            <div><p className="text-lg font-semibold text-critical">{lastVerify.deleted}</p><p className="text-[11px] text-txt-muted">deleted</p></div>
            <div><p className="text-lg font-semibold text-secondary">{lastVerify.restored}</p><p className="text-[11px] text-txt-muted">restored</p></div>
            <div><p className="text-lg font-semibold text-txt-secondary">{lastVerify.unchanged}</p><p className="text-[11px] text-txt-muted">unchanged</p></div>
          </div>
        </Card>
      )}

      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card title="Watched Directories" subtitle="Baseline scope">
          {config ? (
            <>
              <div className="space-y-2">
                {(config.configured_directories ?? []).map((d: string) => (
                  <div key={d} className="flex items-center justify-between gap-2 rounded-lg border border-border/60 bg-bg-secondary px-3 py-2">
                    <Mono className="truncate text-[11px]">{d}</Mono>
                    {(config.effective_directories ?? []).includes(d)
                      ? <Badge tone="green">active</Badge>
                      : <Badge tone="amber">not found on host</Badge>}
                  </div>
                ))}
                {config.configured_directories?.length === 0 && (
                  <EmptyState title="No directories configured" message="Add paths below (admin/engineer), then create a baseline." />
                )}
              </div>
              {can('fim: manage') && (
                <div className="mt-4 border-t border-border/60 pt-4">
                  <p className="mb-1.5 text-xs font-medium text-txt-secondary">Add directories (one absolute path per line)</p>
                  <textarea
                    rows={3} value={newDirs} onChange={(e) => setNewDirs(e.target.value)}
                    placeholder={'/etc/nginx\n/opt/app/config'}
                    className="w-full rounded-lg border border-border bg-bg-secondary px-3 py-2 font-mono text-[12px] text-txt-primary placeholder:text-txt-muted outline-none focus:border-accent/70"
                  />
                  <Button size="sm" className="mt-2" loading={busy === 'dirs'} onClick={saveDirs}>Save Configuration</Button>
                </div>
              )}
            </>
          ) : <p className="text-xs text-txt-muted">Loading configuration…</p>}
        </Card>

        <Card className="lg:col-span-2" title="Integrity Change Records" subtitle="Historical changes"
          actions={
            <Select value={changeFilter} onChange={(e) => { setChangeFilter(e.target.value); setPage(1); }}>
              <option value="">All changes</option>
              {['baseline', 'modified', 'created', 'deleted', 'restored'].map((c) => <option key={c} value={c}>{c}</option>)}
            </Select>
          }>
          <DataTable
            rows={records.items} columns={columns} rowKey={(r) => r.id}
            loading={loading} page={page} total={records.total} onPageChange={setPage} dense
            empty={<EmptyState title="No integrity records" message="Create a baseline first, then run verification passes." />}
          />
        </Card>
      </div>
    </>
  );
}
