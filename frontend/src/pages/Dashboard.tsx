import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle, CheckCircle2, Cpu, Globe, KeyRound, MonitorPlay, Radar, ShieldAlert,
} from 'lucide-react';
import { api } from '../api/client';
import { Badge, Card, EmptyState, ErrorState, Mono, PageHeader, SeverityBadge, Spinner, StatCard, StatusDot, useFormatting } from '../components/ui/primitives';
import { AlertActivityChart, EventsTimelineChart, FailedAuthChart, SeverityPie } from '../components/charts/Charts';

const refreshSeconds = 20;

export default function Dashboard() {
  const [stats, setStats] = useState<any>(null);
  const [timeline, setTimeline] = useState<any[]>([]);
  const [severity, setSeverity] = useState<any[]>([]);
  const [failed, setFailed] = useState<any>(null);
  const [incidents, setIncidents] = useState<any[]>([]);
  const [systems, setSystems] = useState<any[]>([]);
  const [feed, setFeed] = useState<any[]>([]);
  const [activity, setActivity] = useState<any[]>([]);
  const [automation, setAutomation] = useState<any[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [simulated, setSimulated] = useState(false);
  const [alertActivity, setAlertActivity] = useState<any[] | null>(null);
  const { fmtTime, fmtAgo } = useFormatting();

  const load = useCallback(async () => {
    try {
      const [s, tl, sv, fa, inc, sys, act, auto, feed] = await Promise.all([
        api('/dashboard/stats?window=24'),
        api('/dashboard/events-timeline?hours=24'),
        api('/dashboard/severity-distribution?hours=24'),
        api('/dashboard/failed-auth?hours=24'),
        api('/dashboard/recent-incidents?limit=6'),
        api('/dashboard/system-status'),
        api('/dashboard/analyst-activity?limit=8'),
        api('/dashboard/automation-status'),
        api('/dashboard/activity-feed?limit=25'),
      ]);
      setStats(s); setTimeline(tl.series ?? []); setSeverity(sv);
      setFailed(fa); setIncidents(inc); setSystems(sys);
      setActivity(act); setAutomation(auto); setFeed(feed);
      setSimulated(feed.some((e: any) => e.category === 'simulated'));
      setError(null);
    } catch (e: any) {
      setError(e?.detail ?? 'Failed to load dashboard data');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
    const t = setInterval(load, refreshSeconds * 1000);
    return () => clearInterval(t);
  }, [load]);

  useEffect(() => {
    api('/dashboard/alert-activity?hours=48')
      .then((d) => setAlertActivity(d.series ?? []))
      .catch(() => setAlertActivity([]));
  }, []);

  if (loading) return <Spinner label="Initializing SOC telemetry…" />;
  if (error && !stats) return <ErrorState message={error} retry={load} />;

  return (
    <>
      <PageHeader
        title="SOC Command Center"
        subtitle={`Live security operations telemetry — auto-refresh every ${refreshSeconds}s`}
        actions={
          <>
            <Badge tone="green">
              <span className="h-1.5 w-1.5 animate-pulse-dot rounded-full bg-secondary" /> Platform Operational
            </Badge>
            <Badge tone="accent">{stats?.events_in_window ?? 0} events / 24h</Badge>
          </>
        }
      />

      {simulated && (
        <div className="mb-4 flex items-center gap-2.5 rounded-lg border border-warning/50 bg-warning/10 px-4 py-2.5">
          <AlertTriangle size={15} className="text-warning" />
          <p className="text-xs text-txt-primary">
            <span className="font-semibold text-warning">SIMULATED DATA PRESENT.</span> Some events were seeded by the
            demonstration seeder and are clearly labelled — they are not real monitoring telemetry.
          </p>
        </div>
      )}

      {/* Row 1 — KPIs */}
      <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        <StatCard label="Monitored Assets" value={stats.monitored_systems} tone="accent"
          sub={`${stats.systems_online} online · ${stats.systems_degraded} degraded`} icon={<MonitorPlay size={18} />} />
        <StatCard label="Active Alerts" value={stats.active_alerts} tone="amber"
          sub={`${stats.alerts_last_24h} raised in last 24h`} icon={<Radar size={18} />} />
        <StatCard label="Critical Incidents" value={stats.critical_incidents} tone="red"
          sub={`${stats.open_incidents} open total`} icon={<ShieldAlert size={18} />} />
        <StatCard label="Resolved Incidents" value={stats.resolved_incidents} tone="green"
          sub={`${stats.system_health_pct ?? '—'}% fleet health`} icon={<CheckCircle2 size={18} />} />
      </div>

      {/* Row 2 — timeline + severity */}
      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card title="Security Events Timeline" subtitle="24-hour stream, stacked by severity band" className="lg:col-span-2">
          {timeline.length ? <EventsTimelineChart series={timeline} /> : <EmptyState title="No events in window" message="Ingest logs via Log Monitoring to populate the SOC stream." />}
        </Card>
        <Card title="Threat Severity Distribution" subtitle="Proportion of events by severity">
          {severity.length ? <SeverityPie data={severity} /> : <EmptyState title="No severity data" />}
        </Card>
      </div>

      {/* Row 3 — failed auth + recent incidents */}
      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card title="Failed Authentication Attempts" subtitle="24h volume">
          {failed?.series?.length ? (
            <>
              <FailedAuthChart series={failed.series} height={190} />
              {failed.top_sources?.length > 0 && (
                <div className="mt-3 space-y-1.5 border-t border-border/60 pt-3">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-txt-muted">Top offending sources</p>
                  {failed.top_sources.slice(0, 3).map((t: any) => (
                    <div key={t.ip} className="flex items-center justify-between">
                      <Mono className="text-[11px]">{t.ip}</Mono>
                      <span className="tabular text-xs text-warning">{t.count} failures</span>
                    </div>
                  ))}
                </div>
              )}
            </>
          ) : <EmptyState title="No failed authentications" message="Failed logins will appear here when detected." />}
        </Card>
        <Card title="Recent Security Incidents" subtitle="Latest updates" className="lg:col-span-2"
          actions={<Link to="/incidents" className="text-xs text-accent hover:underline">View all →</Link>}>
          {incidents.length ? (
            <div className="space-y-2">
              {incidents.map((i: any) => (
                <Link key={i.id} to="/incidents"
                  className="flex items-center justify-between gap-3 rounded-lg border border-border/60 bg-bg-secondary px-3.5 py-2.5 transition-colors hover:border-txt-muted">
                  <div className="min-w-0">
                    <p className="truncate text-[13px] font-medium text-txt-primary">{i.title}</p>
                    <p className="mt-0.5 text-[11px] text-txt-muted">
                      <span className="font-mono">{i.ref}</span> · detected {fmtAgo(i.detected_at)}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <SeverityBadge severity={i.severity} />
                    <StatusDot status={i.status} />
                  </div>
                </Link>
              ))}
            </div>
          ) : <EmptyState title="No incidents recorded" message="Incidents raised by detection rules or analysts appear here." />}
        </Card>
      </div>

      {/* Row 4 — activity feed + monitored systems */}
      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card title="Live Security Activity" subtitle="Streaming event feed" className="lg:col-span-2"
          actions={<Link to="/logs" className="text-xs text-accent hover:underline">Log Monitoring →</Link>}>
          {feed.length ? (
            <div className="max-h-[420px] space-y-1.5 overflow-y-auto pr-1">
              {feed.map((e: any) => (
                <div key={e.id} className="flex items-start gap-3 rounded-lg border border-border/50 bg-bg-secondary px-3.5 py-2">
                  <span className={`mt-1 h-1.5 w-1.5 shrink-0 rounded-full ${
                    e.severity === 'critical' || e.severity === 'high' ? 'bg-critical' :
                    e.severity === 'medium' ? 'bg-warning' : 'bg-accent'}`} />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <Mono className="text-[10.5px] text-txt-muted">{fmtTime(e.timestamp).split(' ').slice(-1)[0]}</Mono>
                      <span className="text-[11px] font-medium text-txt-secondary">{e.source}</span>
                      <Badge tone={e.category === 'simulated' ? 'amber' : 'neutral'}>{e.event_type}</Badge>
                      <SeverityBadge severity={e.severity} />
                      {e.investigation !== 'unassigned' && <Badge tone="green">{e.investigation}</Badge>}
                    </div>
                    <p className="mt-1 truncate text-xs text-txt-secondary">{e.description}</p>
                  </div>
                </div>
              ))}
            </div>
          ) : <EmptyState title="Event stream is empty" message="Ingest authentication logs via the Log Monitoring module to see live SOC activity." />}
        </Card>

        <Card title="System Monitoring Status" subtitle="Fleet health" actions={<Link to="/overview" className="text-xs text-accent hover:underline">Overview →</Link>}>
          {systems.length ? (
            <div className="space-y-2">
              {systems.map((s: any) => (
                <div key={s.id} className="flex items-center justify-between gap-3 rounded-lg border border-border/60 bg-bg-secondary px-3.5 py-2.5">
                  <div className="min-w-0">
                    <p className="truncate text-[13px] font-medium text-txt-primary">{s.hostname}</p>
                    <Mono className="text-[10.5px]">{s.ip_address} · {s.operating_system}</Mono>
                  </div>
                  <StatusDot status={s.status} />
                </div>
              ))}
            </div>
          ) : <EmptyState title="No monitored assets" message="Register assets to track fleet health." />}
        </Card>
      </div>

      {/* Row 5 — analyst activity + automation */}
      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card title="Latest Analyst Activity" subtitle="Audited platform actions">
          {activity.length ? (
            <div className="space-y-1.5">
              {activity.map((a: any) => (
                <div key={a.id} className="flex items-center gap-3 rounded-lg px-3 py-1.5 hover:bg-card-elevated">
                  <Mono className="w-32 shrink-0 text-[10.5px] text-txt-muted">{fmtAgo(a.timestamp)}</Mono>
                  <span className="truncate text-xs text-txt-secondary">
                    <span className="font-mono text-[11px] text-txt-primary">{(a.user_email ?? 'anonymous').split('@')[0]}</span>
                    {' — '}{a.action.replace(/_/g, ' ')}
                    {a.resource && <span className="text-txt-muted"> ({a.resource})</span>}
                  </span>
                </div>
              ))}
            </div>
          ) : <EmptyState title="No analyst activity yet" />}
        </Card>
        <Card title="Automation Status" subtitle="Recent workflow executions"
          actions={<Link to="/automation" className="text-xs text-accent hover:underline">Automation Center →</Link>}>
          {automation.length ? (
            <div className="space-y-2">
              {automation.map((r: any) => (
                <div key={r.id} className="flex items-center justify-between gap-3 rounded-lg border border-border/60 bg-bg-secondary px-3.5 py-2.5">
                  <div>
                    <p className="text-[13px] font-medium text-txt-primary">Workflow #{r.task_id}</p>
                    <p className="text-[11px] text-txt-muted">
                      {fmtAgo(r.started_at)} · {r.trigger} · {(r.triggered_by ?? 'unknown').split('@')[0]}
                    </p>
                  </div>
                  <div className="flex items-center gap-2.5">
                    <Mono className="text-[10.5px]">{typeof r.execution_time === 'number' ? r.execution_time.toFixed(1) : '—'}s</Mono>
                    <StatusDot status={r.status} />
                  </div>
                </div>
              ))}
            </div>
          ) : <EmptyState title="No automation runs yet" message="Execute workflows from the Automation Center." />}
        </Card>
      </div>

      {/* alert activity chart */}
      <Card className="mt-4" title="Alert Activity" subtitle="Alerts raised per hour, by severity (48h)">
        {alertActivity === null ? (
          <div className="h-48" />
        ) : alertActivity.length ? (
          <AlertActivityChart series={alertActivity} height={200} />
        ) : (
          <EmptyState title="No alerts yet" message="Run the detection engine to evaluate events against rules." />
        )}
      </Card>
    </>
  );
}
