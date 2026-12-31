import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart,
  ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';

export const COLORS = {
  critical: '#FF4757', high: '#FF4757', medium: '#FFB020', low: '#38BDF8',
  info: '#8FA3BA', accent: '#00E5FF', green: '#00D68F',
};

const tooltipStyle = {
  backgroundColor: '#111C2C',
  border: '1px solid #25364D',
  borderRadius: 8,
  fontSize: 12,
  color: '#EAF2FF',
};

const hhmm = (ts: string) => {
  const d = new Date(ts.endsWith('Z') || ts.includes('+') ? ts : `${ts}Z`);
  return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
};

export function EventsTimelineChart({ series, height = 240 }: {
  series: { timestamp: string; critical: number; medium: number; low: number; total: number }[];
  height?: number;
}) {
  const data = series.map((s) => ({ ...s, label: hhmm(s.timestamp) }));
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={data} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
        <defs>
          <linearGradient id="gCrit" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={COLORS.critical} stopOpacity={0.32} />
            <stop offset="100%" stopColor={COLORS.critical} stopOpacity={0.02} />
          </linearGradient>
          <linearGradient id="gMed" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={COLORS.medium} stopOpacity={0.28} />
            <stop offset="100%" stopColor={COLORS.medium} stopOpacity={0.02} />
          </linearGradient>
          <linearGradient id="gLow" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={COLORS.accent} stopOpacity={0.24} />
            <stop offset="100%" stopColor={COLORS.accent} stopOpacity={0.02} />
          </linearGradient>
        </defs>
        <CartesianGrid stroke="#1B2940" strokeDasharray="3 6" vertical={false} />
        <XAxis dataKey="label" tickLine={false} axisLine={{ stroke: '#25364D' }} interval="preserveStartEnd" minTickGap={28} />
        <YAxis tickLine={false} axisLine={false} width={38} />
        <Tooltip contentStyle={tooltipStyle} cursor={{ stroke: '#25364D' }} />
        <Area type="monotone" dataKey="critical" stackId="1" stroke={COLORS.critical} fill="url(#gCrit)" name="critical/high" />
        <Area type="monotone" dataKey="medium" stackId="1" stroke={COLORS.medium} fill="url(#gMed)" name="medium" />
        <Area type="monotone" dataKey="low" stackId="1" stroke={COLORS.accent} fill="url(#gLow)" name="low/info" />
      </AreaChart>
    </ResponsiveContainer>
  );
}

export function SeverityPie({ data, height = 240 }: { data: { severity: string; count: number }[]; height?: number }) {
  const total = data.reduce((a, b) => a + b.count, 0);
  return (
    <ResponsiveContainer width="100%" height={height}>
      <PieChart>
        <Pie
          data={data} dataKey="count" nameKey="severity" innerRadius="58%" outerRadius="82%"
          paddingAngle={3} strokeWidth={0}
        >
          {data.map((d) => (
            <Cell key={d.severity} fill={COLORS[d.severity as keyof typeof COLORS] ?? '#8FA3BA'} />
          ))}
        </Pie>
        <Tooltip
          contentStyle={tooltipStyle}
          formatter={(v: any, name: string) => [`${v} (${total ? Math.round((v / total) * 100) : 0}%)`, name]}
        />
        <Legend wrapperStyle={{ fontSize: 11, color: '#8FA3BA' }} />
      </PieChart>
    </ResponsiveContainer>
  );
}

export function FailedAuthChart({ series, height = 240 }: {
  series: { timestamp: string; count: number }[]; height?: number;
}) {
  const data = series.map((s) => ({ ...s, label: hhmm(s.timestamp) }));
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
        <CartesianGrid stroke="#1B2940" strokeDasharray="3 6" vertical={false} />
        <XAxis dataKey="label" tickLine={false} axisLine={{ stroke: '#25364D' }} minTickGap={26} />
        <YAxis tickLine={false} axisLine={false} width={38} allowDecimals={false} />
        <Tooltip contentStyle={tooltipStyle} cursor={{ fill: 'rgba(0,229,255,.06)' }} />
        <Bar dataKey="count" name="failed logins" fill={COLORS.accent} radius={[3, 3, 0, 0]} maxBarSize={22} />
      </BarChart>
    </ResponsiveContainer>
  );
}

export function AlertActivityChart({ series, height = 240 }: {
  series: any[]; height?: number;
}) {
  const data = series.map((s: any) => ({ ...s, label: hhmm(s.timestamp) }));
  const keys = ['critical', 'high', 'medium', 'low', 'info'];
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
        <CartesianGrid stroke="#1B2940" strokeDasharray="3 6" vertical={false} />
        <XAxis dataKey="label" tickLine={false} axisLine={{ stroke: '#25364D' }} minTickGap={26} />
        <YAxis tickLine={false} axisLine={false} width={38} allowDecimals={false} />
        <Tooltip contentStyle={tooltipStyle} cursor={{ fill: 'rgba(0,229,255,.06)' }} />
        <Legend wrapperStyle={{ fontSize: 11, color: '#8FA3BA' }} />
        {keys.map((k) => (
          <Bar key={k} dataKey={k} stackId="a" fill={COLORS[k as keyof typeof COLORS] ?? '#8FA3BA'} maxBarSize={18} />
        ))}
      </BarChart>
    </ResponsiveContainer>
  );
}
