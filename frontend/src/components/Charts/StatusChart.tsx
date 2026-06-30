import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, Legend } from 'recharts';
import type { StatusDistribution } from '../../types';

interface StatusChartProps {
  data: StatusDistribution[];
}

const STATUS_COLORS: Record<string, string> = {
  '2xx': '#10b981',  // emerald
  '3xx': '#3b82f6',  // blue
  '4xx': '#f59e0b',  // amber
  '5xx': '#f43f5e',  // rose
};

function getStatusGroup(code: number): string {
  if (code < 300) return '2xx';
  if (code < 400) return '3xx';
  if (code < 500) return '4xx';
  return '5xx';
}

function CustomTooltip({ active, payload }: any) {
  if (!active || !payload?.length) return null;
  const d = payload[0]!.payload;
  return (
    <div className="custom-tooltip">
      <p className="text-sm font-semibold text-white">HTTP {d.status_code}</p>
      <p className="text-sm text-gray-400">{d.count.toLocaleString()} requests ({(d.percentage * 100).toFixed(1)}%)</p>
    </div>
  );
}

function CustomLabel({ cx, cy, midAngle, innerRadius, outerRadius, payload }: any) {
  if (payload.percentage < 0.04) return null;
  const RADIAN = Math.PI / 180;
  const radius = innerRadius + (outerRadius - innerRadius) * 0.5;
  const x = cx + radius * Math.cos(-midAngle * RADIAN);
  const y = cy + radius * Math.sin(-midAngle * RADIAN);
  return (
    <text x={x} y={y} fill="white" textAnchor="middle" dominantBaseline="central" fontSize={11} fontWeight={600}>
      {payload.status_code}
    </text>
  );
}

export default function StatusChart({ data }: StatusChartProps) {
  const chartData = data.map(d => ({
    ...d,
    group: getStatusGroup(d.status_code),
    color: STATUS_COLORS[getStatusGroup(d.status_code)] || '#6b7280',
  }));

  // Summary by group
  const groups = Object.entries(
    chartData.reduce<Record<string, number>>((acc, d) => {
      acc[d.group] = (acc[d.group] || 0) + d.count;
      return acc;
    }, {})
  ).sort(([a], [b]) => a.localeCompare(b));

  return (
    <div className="glass-card p-6 animate-slide-up" style={{ animationDelay: '300ms', animationFillMode: 'both' }}>
      <h3 className="text-lg font-semibold text-white mb-1">Status Codes</h3>
      <p className="text-sm text-gray-500 mb-4">HTTP response distribution</p>

      <div className="h-56">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={chartData}
              cx="50%"
              cy="50%"
              innerRadius={55}
              outerRadius={90}
              paddingAngle={2}
              dataKey="count"
              labelLine={false}
              label={CustomLabel}
            >
              {chartData.map((entry, i) => (
                <Cell key={i} fill={entry.color} stroke="transparent" />
              ))}
            </Pie>
            <Tooltip content={<CustomTooltip />} />
          </PieChart>
        </ResponsiveContainer>
      </div>

      {/* Legend */}
      <div className="flex justify-center gap-4 mt-2">
        {groups.map(([group, count]) => (
          <div key={group} className="flex items-center gap-1.5">
            <div className="w-2.5 h-2.5 rounded-full" style={{ background: STATUS_COLORS[group] }} />
            <span className="text-xs text-gray-400">{group}</span>
            <span className="text-xs font-semibold text-gray-300">{count}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
