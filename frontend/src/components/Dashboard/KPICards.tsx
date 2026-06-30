import { Activity, Globe, AlertTriangle, BarChart3 } from 'lucide-react';
import type { OverviewStats } from '../../types';

interface KPICardsProps {
  overview: OverviewStats;
  threatCount: number;
}

const cards = [
  {
    key: 'requests',
    label: 'Total Requests',
    icon: Activity,
    gradient: 'from-blue-500 to-cyan-500',
    bg: 'bg-blue-500/10',
    getValue: (o: OverviewStats) => o.total_requests.toLocaleString(),
    getSub: (o: OverviewStats) => `${o.avg_requests_per_hour}/hr avg`,
  },
  {
    key: 'ips',
    label: 'Unique IPs',
    icon: Globe,
    gradient: 'from-brand-500 to-purple-500',
    bg: 'bg-brand-500/10',
    getValue: (o: OverviewStats) => o.unique_ips.toLocaleString(),
    getSub: () => 'sources detected',
  },
  {
    key: 'errors',
    label: 'Error Rate',
    icon: BarChart3,
    gradient: 'from-amber-500 to-orange-500',
    bg: 'bg-amber-500/10',
    getValue: (o: OverviewStats) => `${(o.error_rate * 100).toFixed(1)}%`,
    getSub: (o: OverviewStats) => {
      if (o.error_rate > 0.3) return 'High — investigate';
      if (o.error_rate > 0.1) return 'Moderate';
      return 'Healthy';
    },
  },
  {
    key: 'threats',
    label: 'Threats',
    icon: AlertTriangle,
    gradient: 'from-rose-500 to-red-500',
    bg: 'bg-rose-500/10',
    getValue: (_o: OverviewStats, tc: number) => tc.toString(),
    getSub: (_o: OverviewStats, tc: number) =>
      tc > 0 ? 'alerts detected' : 'No threats',
  },
] as const;

export default function KPICards({ overview, threatCount }: KPICardsProps) {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      {cards.map((card, i) => {
        const Icon = card.icon;
        return (
          <div
            key={card.key}
            className="glass-card-hover p-5 animate-slide-up"
            style={{ animationDelay: `${i * 100}ms`, animationFillMode: 'both' }}
          >
            <div className="flex items-start justify-between mb-3">
              <div className={`p-2.5 rounded-xl ${card.bg}`}>
                <Icon className={`w-5 h-5 bg-gradient-to-r ${card.gradient} bg-clip-text`}
                  style={{ color: card.gradient.includes('rose') ? '#f43f5e' :
                                  card.gradient.includes('amber') ? '#f59e0b' :
                                  card.gradient.includes('brand') ? '#6366f1' : '#3b82f6' }}
                />
              </div>
              <span className="text-xs font-medium text-gray-500 uppercase tracking-wider">
                {card.label}
              </span>
            </div>
            <p className="text-3xl font-bold text-white mb-1">
              {card.getValue(overview, threatCount)}
            </p>
            <p className="text-sm text-gray-500">
              {card.getSub(overview, threatCount)}
            </p>
          </div>
        );
      })}
    </div>
  );
}
