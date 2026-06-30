import { AlertTriangle } from 'lucide-react';
import type { TopIPEntry } from '../../types';

interface TopIPsTableProps {
  data: TopIPEntry[];
}

export default function TopIPsTable({ data }: TopIPsTableProps) {
  return (
    <div className="glass-card p-6 animate-slide-up" style={{ animationDelay: '350ms', animationFillMode: 'both' }}>
      <h3 className="text-lg font-semibold text-white mb-1">Top IPs</h3>
      <p className="text-sm text-gray-500 mb-4">Most active source addresses</p>

      <div className="overflow-x-auto">
        <table className="w-full">
          <thead>
            <tr className="text-xs text-gray-500 uppercase tracking-wider border-b border-gray-800">
              <th className="text-left pb-3 pl-3 font-medium">IP Address</th>
              <th className="text-right pb-3 font-medium">Requests</th>
              <th className="text-right pb-3 font-medium">Errors</th>
              <th className="text-right pb-3 font-medium">Paths</th>
              <th className="text-right pb-3 pr-3 font-medium">Status</th>
            </tr>
          </thead>
          <tbody>
            {data.map((ip, i) => {
              const errorRate = ip.request_count > 0 ? ip.error_count / ip.request_count : 0;
              return (
                <tr
                  key={ip.ip}
                  className="border-b border-gray-800/50 hover:bg-gray-800/30 transition-colors"
                >
                  <td className="py-3 pl-3">
                    <div className="flex items-center gap-2">
                      {ip.is_suspicious && (
                        <AlertTriangle className="w-3.5 h-3.5 text-amber-400 flex-shrink-0" />
                      )}
                      <code className="text-sm text-gray-200 font-mono">{ip.ip}</code>
                    </div>
                  </td>
                  <td className="py-3 text-right">
                    <span className="text-sm font-semibold text-white">
                      {ip.request_count.toLocaleString()}
                    </span>
                  </td>
                  <td className="py-3 text-right">
                    <span className={`text-sm font-medium ${
                      errorRate > 0.5 ? 'text-rose-400' :
                      errorRate > 0.2 ? 'text-amber-400' : 'text-gray-400'
                    }`}>
                      {ip.error_count}
                    </span>
                  </td>
                  <td className="py-3 text-right text-sm text-gray-400">
                    {ip.unique_paths}
                  </td>
                  <td className="py-3 pr-3 text-right">
                    {ip.is_suspicious ? (
                      <span className="text-xs px-2 py-0.5 rounded-full badge-high font-medium">
                        Suspicious
                      </span>
                    ) : (
                      <span className="text-xs px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 font-medium">
                        Normal
                      </span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
