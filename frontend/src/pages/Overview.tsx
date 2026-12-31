import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api/client';
import { Badge, Card, EmptyState, Mono, PageHeader, SeverityBadge, Spinner, StatCard, StatusDot, useFormatting } from '../components/ui/primitives';
import { SeverityPie } from '../components/charts/Charts';

/** Security Overview — broader analytical view across modules. */
export default function Overview() {
  const [stats, setStats] = useState<any>(null);
  const [failed, setFailed] = useState<any>(null);
  const [severity, setSeverity] = useState<any[]>([]);
  const [indicators, setIndicators] = useState<any[]>([]);
  const [scans, setScans] = useState<any[]>([]);
  const { fmtAgo } = useFormatting();

  useEffect(() => {
    Promise.all([
      api('/dashboard/stats?window=168'),
      api('/dashboard/failed-auth?hours=168'),
      api('/dashboard/severity-distribution?hours=168'),
      api('/intel/indicators?page_size=8').catch(() => ({ items: [] })),
      api('/redteam/scans?limit=6').catch(() => []),
    ]).then(([s, f, sv, ind, sc]) => {
      setStats(s); setFailed(f); setSeverity(sv); setIndicators(ind.items ?? []); setScans(sc);
    }).catch(() => {});
  }, []);

  if (!stats) return <Spinner label="Compiling weekly overview…" />;

  const hourBuckets: Record<string, number> = {};
  (failed?.series ?? []).forEach((s: any) => {
    const d = new Date(s.timestamp.endsWith('Z') ? s.timestamp : `${s.timestamp}Z`);
    const key = d.toLocaleDateString(undefined, { weekday: 'short' });
    hourBuckets[key] = (hourBuckets[key] ?? 0) + s.count;
  });
  const week = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

  return (
    <>
      <PageHeader
        title="Security Overview"
        subtitle="Cross-module posture summary — 7-day window"
        actions={<Badge tone="accent">Week to date</Badge>}
      />

      <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        <StatCard label="Events (7d)" value={stats.events_in_window} tone="accent" />
        <StatCard label="Failed Logins (24h)" value={stats.failed_logins_24h} tone="amber" />
        <StatCard label="Suspicious IPs" value={stats.suspicious_ips} tone="red" sub="sources with failed auth" />
        <StatCard label="Open Incidents" value={stats.open_incidents} tone="red" sub={`${stats.resolved_incidents} resolved`} />
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card title="Failed Authentication by Day" subtitle="7-day distribution">
          {(failed?.total ?? 0) > 0 ? (
            <div className="flex h-48 items-end gap-3 px-2">
              {week.map((day) => {
                const count = hourBuckets[day] ?? 0;
                const max = Math.max(...Object.values(hourBuckets), 1);
                return (
                  <div key={day} className="flex flex-1 flex-col items-center gap-2">
                    <div className="w-full rounded-t bg-gradient-to-t from-accent/25 to-accent/70"
                      style={{ height: `${Math.max((count / max) * 160, 4)}px` }} />
                    <Mono className="text-[10px]">{count}</Mono>
                    <span className="text-[10px] uppercase text-txt-muted">{day}</span>
                  </div>
                );
              })}
            </div>
          ) : <EmptyState title="No failed authentications recorded" />}
        </Card>

        <Card title="Severity Mix (7d)">
          {severity.length ? <SeverityPie data={severity} height={190} /> : <EmptyState title="No events recorded" />}
        </Card>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card title="Recent Threat Indicators" subtitle="Investigated / locally flagged"
          actions={<Link to="/intel" className="text-xs text-accent hover:underline">Intelligence Center →</Link>}>
          {indicators.length ? (
            <div className="space-y-2">
              {indicators.map((i: any) => (
                <div key={i.id} className="flex items-center justify-between gap-3 rounded-lg border border-border/60 bg-bg-secondary px-3.5 py-2.5">
                  <div className="min-w-0">
                    <Mono className="truncate">{i.indicator}</Mono>
                    <p className="mt-0.5 text-[11px] text-txt-muted">{i.indicator_type} · src: {i.source} · {fmtAgo(i.created_at)}</p>
                  </div>
                  <Badge tone={i.reputation === 'malicious' ? 'red' : i.reputation === 'suspicious' ? 'amber' : 'neutral'}>
                    {i.reputation} {i.risk_score ? `· ${Math.round(i.risk_score)}` : ''}
                  </Badge>
                </div>
              ))}
            </div>
          ) : <EmptyState title="No indicators yet" message="Investigate IPs or hashes in the Threat Intelligence Center." />}
        </Card>

        <Card title="Recent Network Assessments" subtitle="Authorized scans only"
          actions={<Link to="/scan" className="text-xs text-accent hover:underline">Network Assessment →</Link>}>
          {scans.length ? (
            <div className="space-y-2">
              {scans.map((s: any) => (
                <div key={s.id} className="flex items-center justify-between gap-3 rounded-lg border border-border/60 bg-bg-secondary px-3.5 py-2.5">
                  <div className="min-w-0">
                    <Mono className="truncate">{s.target}</Mono>
                    <p className="mt-0.5 text-[11px] text-txt-muted">{s.scanner} scanner · {fmtAgo(s.started_at)}</p>
                  </div>
                  <div className="flex items-center gap-2.5">
                    <Mono className="text-[11px]">{s.ports_found} ports</Mono>
                    <StatusDot status={s.status} />
                  </div>
                </div>
              ))}
            </div>
          ) : <EmptyState title="No assessments yet" message="Authorized network scans appear here." />}
        </Card>
      </div>
    </>
  );
}
