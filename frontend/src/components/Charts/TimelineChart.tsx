import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend,
} from 'recharts';
import type { TimelinePoint } from '../../types';

interface TimelineChartProps {
  data: TimelinePoint[];
}

function formatHour(timestamp: string): string {
  const d = new Date(timestamp);
  return d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: false });
}

function CustomTooltip({ active, payload, label }: any) {
  if (!active || !payload?.length) return null;
  return (
    <div className="custom-tooltip">
      <p className="text-sm font-semibold text-white mb-2">{label}</p>
      {payload.map((entry: any) => (
        <div key={entry.dataKey} className="flex items-center gap-2 text-sm">
          <div className="w-2.5 h-2.5 rounded-full" style={{ background: entry.color }} />
          <span className="text-gray-400">{entry.name}:</span>
          <span className="text-white font-medium">{entry.value}</span>
        </div>
      ))}
    </div>
  );
}

export default function TimelineChart({ data }: TimelineChartProps) {
  const chartData = data.map(d => ({
    ...d,
    time: formatHour(d.timestamp),
  }));

  return (
    <div className="glass-card p-6 animate-slide-up" style={{ animationDelay: '200ms', animationFillMode: 'both' }}>
      <h3 className="text-lg font-semibold text-white mb-1">Request Timeline</h3>
      <p className="text-sm text-gray-500 mb-6">Hourly breakdown of traffic, errors, and auth failures</p>

      <div className="h-72">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={chartData} margin={{ top: 5, right: 10, left: -10, bottom: 0 }}>
            <defs>
              <linearGradient id="gradTotal" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3} />
                <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="gradErrors" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.3} />
                <stop offset="95%" stopColor="#f43f5e" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="gradAuth" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#f59e0b" stopOpacity={0.3} />
                <stop offset="95%" stopColor="#f59e0b" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
            <XAxis dataKey="time" tick={{ fill: '#6b7280', fontSize: 12 }} axisLine={{ stroke: '#1f2937' }} />
            <YAxis tick={{ fill: '#6b7280', fontSize: 12 }} axisLine={{ stroke: '#1f2937' }} />
            <Tooltip content={<CustomTooltip />} />
            <Legend wrapperStyle={{ paddingTop: 16, fontSize: 13, color: '#9ca3af' }} />
            <Area type="monotone" dataKey="total_requests" name="Total" stroke="#3b82f6" fill="url(#gradTotal)" strokeWidth={2} />
            <Area type="monotone" dataKey="error_requests" name="Errors" stroke="#f43f5e" fill="url(#gradErrors)" strokeWidth={2} />
            <Area type="monotone" dataKey="auth_failures" name="Auth Failures" stroke="#f59e0b" fill="url(#gradAuth)" strokeWidth={2} />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
