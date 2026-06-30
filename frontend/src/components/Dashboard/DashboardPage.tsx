import { Loader2 } from 'lucide-react';
import type { DashboardResponse } from '../../types';
import KPICards from './KPICards';
import TimelineChart from '../Charts/TimelineChart';
import StatusChart from '../Charts/StatusChart';
import AuthChart from '../Charts/AuthChart';
import ThreatAlerts from '../Charts/ThreatAlerts';
import TopIPsTable from '../Charts/TopIPsTable';

interface DashboardPageProps {
  data: DashboardResponse | null;
  isLoading: boolean;
  error: string | null;
}

export default function DashboardPage({ data, isLoading, error }: DashboardPageProps) {
  if (isLoading) {
    return (
      <div className="min-h-[60vh] flex flex-col items-center justify-center gap-4">
        <Loader2 className="w-10 h-10 text-brand-400 animate-spin" />
        <p className="text-gray-400 text-lg">Loading analysis...</p>
      </div>
    );
  }

  if (error) {
    return (
      <div className="min-h-[60vh] flex flex-col items-center justify-center gap-4">
        <div className="text-center p-8 glass-card max-w-md">
          <p className="text-red-400 text-lg font-semibold mb-2">Failed to load dashboard</p>
          <p className="text-gray-500 text-sm">{error}</p>
        </div>
      </div>
    );
  }

  if (!data) return null;

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6 space-y-6">
      {/* Date range */}
      {data.overview.date_range_start && data.overview.date_range_end && (
        <div className="flex items-center gap-2 text-sm text-gray-500 animate-fade-in">
          <span>Log period:</span>
          <span className="text-gray-300 font-medium">
            {new Date(data.overview.date_range_start).toLocaleDateString('en-US', {
              month: 'short', day: 'numeric', year: 'numeric',
              hour: '2-digit', minute: '2-digit',
            })}
          </span>
          <span>→</span>
          <span className="text-gray-300 font-medium">
            {new Date(data.overview.date_range_end).toLocaleDateString('en-US', {
              month: 'short', day: 'numeric', year: 'numeric',
              hour: '2-digit', minute: '2-digit',
            })}
          </span>
        </div>
      )}

      {/* KPI Cards */}
      <KPICards overview={data.overview} threatCount={data.threats.length} />

      {/* Timeline */}
      <TimelineChart data={data.timeline} />

      {/* Charts row: Status + Auth */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <StatusChart data={data.status_distribution} />
        <AuthChart data={data.auth_summary} />
      </div>

      {/* Threats */}
      <ThreatAlerts threats={data.threats} />

      {/* Top IPs */}
      <TopIPsTable data={data.top_ips} />

      {/* Footer */}
      <footer className="text-center py-8 text-sm text-gray-600">
        Security Log Analyzer
      </footer>
    </div>
  );
}
