import { AlertOctagon, AlertTriangle, Info, ChevronDown, ChevronUp } from 'lucide-react';
import { useState } from 'react';
import type { ThreatAlert, SeverityLevel } from '../../types';

interface ThreatAlertsProps {
  threats: ThreatAlert[];
}

const severityConfig: Record<SeverityLevel, { badge: string; icon: typeof AlertOctagon; color: string }> = {
  critical: { badge: 'badge-critical', icon: AlertOctagon, color: 'text-red-400' },
  high:     { badge: 'badge-high',     icon: AlertTriangle, color: 'text-orange-400' },
  medium:   { badge: 'badge-medium',   icon: AlertTriangle, color: 'text-amber-400' },
  low:      { badge: 'badge-low',      icon: Info,          color: 'text-blue-400' },
  info:     { badge: 'badge-info',     icon: Info,          color: 'text-gray-400' },
};

const categoryLabels: Record<string, string> = {
  brute_force:         'Brute Force',
  path_traversal:      'Path Traversal',
  scanning:            'Scanning',
  unauthorized_access: 'Unauthorized Access',
};

function formatTime(ts: string): string {
  return new Date(ts).toLocaleTimeString('en-US', {
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
  });
}

export default function ThreatAlerts({ threats }: ThreatAlertsProps) {
  const [expanded, setExpanded] = useState<Set<number>>(new Set());
  const [showAll, setShowAll] = useState(false);

  const displayed = showAll ? threats : threats.slice(0, 8);

  const toggleExpand = (i: number) => {
    setExpanded(prev => {
      const next = new Set(prev);
      next.has(i) ? next.delete(i) : next.add(i);
      return next;
    });
  };

  return (
    <div className="glass-card p-6 animate-slide-up" style={{ animationDelay: '500ms', animationFillMode: 'both' }}>
      <div className="flex items-center justify-between mb-4">
        <div>
          <h3 className="text-lg font-semibold text-white">Threat Alerts</h3>
          <p className="text-sm text-gray-500">{threats.length} security events detected</p>
        </div>
        {/* Summary badges */}
        <div className="flex gap-1.5">
          {(['critical', 'high', 'medium'] as SeverityLevel[]).map(sev => {
            const count = threats.filter(t => t.severity === sev).length;
            if (count === 0) return null;
            return (
              <span key={sev} className={`text-xs px-2 py-0.5 rounded-full font-medium ${severityConfig[sev].badge}`}>
                {count} {sev}
              </span>
            );
          })}
        </div>
      </div>

      <div className="space-y-2">
        {displayed.map((threat, i) => {
          const config = severityConfig[threat.severity];
          const Icon = config.icon;
          const isExpanded = expanded.has(i);

          return (
            <div
              key={i}
              className="bg-gray-800/40 border border-gray-800 rounded-xl overflow-hidden 
                         hover:border-gray-700 transition-colors cursor-pointer"
              onClick={() => toggleExpand(i)}
            >
              <div className="flex items-center gap-3 px-4 py-3">
                <Icon className={`w-4 h-4 flex-shrink-0 ${config.color}`} />
                <span className={`text-xs px-2 py-0.5 rounded-full font-medium ${config.badge}`}>
                  {threat.severity.toUpperCase()}
                </span>
                <span className="text-xs text-gray-500 bg-gray-800 px-2 py-0.5 rounded">
                  {categoryLabels[threat.category] || threat.category}
                </span>
                <code className="text-xs text-gray-300 font-mono ml-auto mr-2">{threat.source_ip}</code>
                <span className="text-xs text-gray-500">{threat.event_count} events</span>
                {isExpanded ? (
                  <ChevronUp className="w-3.5 h-3.5 text-gray-600" />
                ) : (
                  <ChevronDown className="w-3.5 h-3.5 text-gray-600" />
                )}
              </div>

              {isExpanded && (
                <div className="px-4 pb-3 pt-1 border-t border-gray-800/60 animate-slide-down">
                  <p className="text-sm text-gray-400 mb-2">{threat.description}</p>
                  <div className="flex gap-4 text-xs text-gray-500">
                    <span>First seen: <span className="text-gray-400">{formatTime(threat.first_seen)}</span></span>
                    <span>Last seen: <span className="text-gray-400">{formatTime(threat.last_seen)}</span></span>
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>

      {threats.length > 8 && (
        <button
          onClick={() => setShowAll(!showAll)}
          className="w-full mt-3 py-2 text-sm text-gray-400 hover:text-gray-300 transition-colors"
        >
          {showAll ? 'Show less' : `Show all ${threats.length} alerts`}
        </button>
      )}
    </div>
  );
}
