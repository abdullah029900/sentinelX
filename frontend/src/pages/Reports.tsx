import { useCallback, useEffect, useState } from 'react';
import { Download, FileText } from 'lucide-react';
import { api, apiDownload } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Badge, Button, Card, EmptyState, Input, Mono, PageHeader, Select, useFormatting } from '../components/ui/primitives';
import { DataTable } from '../components/ui/DataTable';
import type { Report } from '../api/types';
import type { Column } from '../components/ui/DataTable';

const REPORT_TYPES = [
  { value: 'soc_activity', label: 'SOC Activity' },
  { value: 'incidents', label: 'Security Incidents' },
  { value: 'file_integrity', label: 'File Integrity Changes' },
  { value: 'threat_intelligence', label: 'Threat Intelligence' },
  { value: 'network_assessment', label: 'Network Assessments' },
  { value: 'automation', label: 'Automation Executions' },
];

export default function Reports() {
  const { can } = useAuth();
  const { toast } = useToast();
  const { fmtTime, fmtAgo } = useFormatting();
  const [reports, setReports] = useState<Report[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [form, setForm] = useState({ report_type: 'soc_activity', format: 'pdf', days: 30, title: '' });

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const d = await api('/reports?limit=50');
      setReports(d.items ?? []);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  const generate = async () => {
    setBusy(true);
    try {
      const res = await api<Report>('/reports/generate', {
        method: 'POST',
        body: JSON.stringify({
          report_type: form.report_type, format: form.format,
          days: Number(form.days), title: form.title.trim() || null,
        }),
      });
      toast('success', 'Report generated', `${res.report_type} · ${res.format.toUpperCase()} · ${fmtAgo(res.created_at)}`);
      load();
    } catch (e: any) {
      toast('error', 'Generation failed', e?.detail);
    } finally {
      setBusy(false);
    }
  };

  const download = async (rep: Report) => {
    try {
      const blob = await apiDownload(`/reports/${rep.id}/download`);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = rep.file_name ?? `sentinelx_${rep.report_type}_${rep.id}.${rep.format}`;
      a.click();
      URL.revokeObjectURL(url);
      toast('success', 'Download started', `Report #${rep.id} (${rep.format.toUpperCase()})`);
    } catch (e: any) {
      toast('error', 'Download failed', e?.detail);
    }
  };

  const columns: Column<Report>[] = [
    { key: 'created_at', header: 'Generated', render: (r) => <Mono className="text-[11px]">{fmtTime(r.created_at)}</Mono> },
    {
      key: 'title', header: 'Report',
      render: (r) => (
        <div>
          <p className="text-[12.5px] text-txt-primary">{r.title}</p>
          <p className="text-[10.5px] text-txt-muted">{r.report_type.replace(/_/g, ' ')} · by {(r.generated_by ?? 'system').split('@')[0]}</p>
        </div>
      ),
    },
    { key: 'format', header: 'Format', render: (r) => (
      <Badge tone={r.format === 'pdf' ? 'accent' : r.format === 'csv' ? 'neutral' : 'green'}>{r.format.toUpperCase()}</Badge>
    ) },
    { key: 'params', header: 'Period', render: (r) => <Mono className="text-[11px]">{r.params?.days ? `${r.params.days}d` : '—'}</Mono> },
    { key: 'size', header: 'Size', render: (r) => <Mono className="text-[11px]">{r.size ? `${(r.size / 1024).toFixed(1)}K` : '—'}</Mono> },
    {
      key: 'actions', header: '', sortable: false,
      render: (r) => (
        <Button size="sm" variant="outline" icon={<Download size={12} />} onClick={() => download(r)}>
          Download
        </Button>
      ),
    },
  ];

  return (
    <>
      <PageHeader
        title="Security Reporting"
        subtitle="Branded PDF, CSV and JSON reports generated from live database records"
      />

      <Card className="mb-4" title="Generate Report" subtitle="Data is pulled from the platform database at generation time">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <Select label="Report type" value={form.report_type} onChange={(e) => setForm({ ...form, report_type: e.target.value })}>
            {REPORT_TYPES.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}
          </Select>
          <Select label="Format" value={form.format} onChange={(e) => setForm({ ...form, format: e.target.value })}>
            <option value="pdf">PDF (branded)</option>
            <option value="csv">CSV</option>
            <option value="json">JSON</option>
          </Select>
          <Select label="Period" value={String(form.days)} onChange={(e) => setForm({ ...form, days: Number(e.target.value) })}>
            <option value="1">Last 24 hours</option>
            <option value="7">Last 7 days</option>
            <option value="30">Last 30 days</option>
            <option value="90">Last 90 days</option>
          </Select>
          <Input label="Custom title (optional)" placeholder="auto-generated" value={form.title}
            onChange={(e) => setForm({ ...form, title: e.target.value })} />
          <div className="flex items-end">
            <Button className="w-full" icon={<FileText size={14} />} loading={busy}
              disabled={!can('reports: generate')} onClick={generate}>
              Generate
            </Button>
          </div>
        </div>
      </Card>

      <Card title="Generated Reports" subtitle="Downloadable artifacts with full audit trail">
        <DataTable
          rows={reports} columns={columns} rowKey={(r) => r.id}
          loading={loading} dense
          empty={<EmptyState title="No reports generated yet" message="Generate your first SOC activity report above." />}
        />
      </Card>
    </>
  );
}
