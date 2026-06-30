import { PieChart, Pie, Cell, ResponsiveContainer } from 'recharts';
import { ShieldCheck, ShieldX } from 'lucide-react';
import type { AuthSummary } from '../../types';

interface AuthChartProps {
  data: AuthSummary;
}

export default function AuthChart({ data }: AuthChartProps) {
  const chartData = [
    { name: 'Successful', value: data.successful, color: '#10b981' },
    { name: 'Failed', value: data.failed, color: '#f43f5e' },
  ];

  const isEmpty = data.total_attempts === 0;

  return (
    <div className="glass-card p-6 animate-slide-up" style={{ animationDelay: '400ms', animationFillMode: 'both' }}>
      <h3 className="text-lg font-semibold text-white mb-1">Authentication</h3>
      <p className="text-sm text-gray-500 mb-4">Login success vs failure</p>

      {isEmpty ? (
        <div className="h-48 flex items-center justify-center text-gray-600">
          No login attempts detected
        </div>
      ) : (
        <>
          <div className="h-40 relative">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={chartData}
                  cx="50%"
                  cy="50%"
                  innerRadius={45}
                  outerRadius={65}
                  paddingAngle={3}
                  dataKey="value"
                  startAngle={90}
                  endAngle={-270}
                >
                  {chartData.map((entry, i) => (
                    <Cell key={i} fill={entry.color} stroke="transparent" />
                  ))}
                </Pie>
              </PieChart>
            </ResponsiveContainer>
            {/* Center text */}
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-2xl font-bold text-white">
                {(data.success_rate * 100).toFixed(0)}%
              </span>
              <span className="text-xs text-gray-500">success</span>
            </div>
          </div>

          {/* Stats */}
          <div className="grid grid-cols-2 gap-3 mt-4">
            <div className="flex items-center gap-2 p-2.5 bg-emerald-500/10 rounded-xl">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <div>
                <p className="text-lg font-bold text-emerald-400">{data.successful}</p>
                <p className="text-xs text-gray-500">Successful</p>
              </div>
            </div>
            <div className="flex items-center gap-2 p-2.5 bg-rose-500/10 rounded-xl">
              <ShieldX className="w-4 h-4 text-rose-400" />
              <div>
                <p className="text-lg font-bold text-rose-400">{data.failed}</p>
                <p className="text-xs text-gray-500">Failed</p>
              </div>
            </div>
          </div>

          {/* Brute force IPs */}
          {data.brute_force_ips.length > 0 && (
            <div className="mt-4 p-3 bg-red-500/10 border border-red-500/20 rounded-xl">
              <p className="text-xs font-medium text-red-400 mb-1">⚠ Brute Force Sources</p>
              {data.brute_force_ips.map(ip => (
                <code key={ip} className="block text-xs text-red-300 font-mono">{ip}</code>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}
