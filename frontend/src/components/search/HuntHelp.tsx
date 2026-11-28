import React from 'react';
import { Terminal } from 'lucide-react';

export const HUNT_EXAMPLES: { label: string; query: string }[] = [
  {
    label: 'Password spray: one IP, many users',
    query: 'category:authentication action:failed earliest=-24h | stats count() as fails, dc(user) as users by source_ip | where users >= 5 | sort -fails',
  },
  {
    label: 'Authentication outcomes over time',
    query: 'category:authentication earliest=-7d | timechart span=1h count() by action',
  },
  {
    label: 'Most-called AWS APIs per identity',
    query: 'log_type:cloudtrail | stats count() as calls, dc(parsed_fields.eventName) as apis, values(parsed_fields.errorCode) as errors by user | sort -calls | head 20',
  },
  {
    label: 'CloudTrail logging tampering',
    query: "log_type:cloudtrail | where parsed_fields.eventName in ('StopLogging', 'DeleteTrail', 'UpdateTrail') | table timestamp, user, source_ip, parsed_fields.eventName",
  },
  {
    label: 'Kubernetes exec and secret access',
    query: "log_type:k8s_audit | where parsed_fields.objectRef.subresource = 'exec' or parsed_fields.objectRef.resource = 'secrets' | stats count() by user, parsed_fields.verb",
  },
  {
    label: 'Port fan-out per source',
    query: 'log_type:firewall | stats dc(destination_port) as ports, min(destination_port) as lo, max(destination_port) as hi by source_ip | where ports > 10 | sort -ports',
  },
  {
    label: 'Top talkers',
    query: '* earliest=-24h | top 10 source_ip',
  },
  {
    label: 'Failure ratio per user (eval)',
    query: "category:authentication | eval failed = if(action = 'failed', 1, 0) | stats sum(failed) as failures, count() as total by user | eval pct = round(failures * 100 / total, 1) | where failures > 2 | sort -pct",
  },
];

const COMMANDS: [string, string][] = [
  ['where <expr>', "filter rows: = != < > <= >=, in (...), like 'a%', contains, isnull(), and / or / not"],
  ['eval x = <expr>', 'compute fields: + - * /, if(c, a, b), lower, upper, len, concat, coalesce, round, substr'],
  ['stats <agg> [as n] by f', 'count() dc(f) sum avg min max values(f) earliest(f) latest(f)'],
  ['timechart span=1h <agg> [by f]', 'time series; span 5m / 1h / 1d'],
  ['top [N] f / rare [N] f', 'most / least frequent values with percent'],
  ['sort -f, +g', 'order rows (- descending)'],
  ['head N / tail N', 'first / last N rows'],
  ['table a, b / fields - c', 'choose / drop columns'],
  ['rename a as b / dedup f', 'rename columns / keep first row per value'],
];

const HuntHelp: React.FC<{ onPick: (q: string) => void }> = ({ onPick }) => (
  <div className="cyber-card p-6 mt-6">
    <div className="flex items-center gap-2 mb-2">
      <Terminal className="w-4 h-4 text-cyber-accent" />
      <h3 className="text-sm font-semibold text-cyber-text">Hunting pipelines</h3>
    </div>
    <p className="text-xs text-cyber-muted mb-4">
      Add <span className="font-mono text-cyber-accent">|</span> after a search to aggregate and reshape results, KQL /
      SPL style. Fields are event columns or <span className="font-mono">parsed_fields.&lt;vendor.path&gt;</span>; add{' '}
      <span className="font-mono">earliest=-24h</span> to the filter to bound the time range.
    </p>
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-2 mb-5">
      {HUNT_EXAMPLES.map((ex) => (
        <button
          key={ex.query}
          onClick={() => onPick(ex.query)}
          className="text-left p-3 rounded-lg bg-cyber-bg/50 border border-cyber-border/50 hover:border-cyber-accent/30 hover:bg-cyber-accent/5 transition-all group"
        >
          <p className="text-sm font-medium text-cyber-text group-hover:text-cyber-accent">{ex.label}</p>
          <p className="text-[11px] text-cyber-muted font-mono mt-1 break-all">{ex.query}</p>
        </button>
      ))}
    </div>
    <div className="border-t border-cyber-border/50 pt-4">
      <h4 className="text-xs font-medium text-cyber-muted uppercase tracking-wider mb-3">Commands</h4>
      <dl className="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-1.5 text-xs">
        {COMMANDS.map(([cmd, desc]) => (
          <div key={cmd} className="flex gap-3">
            <dt className="font-mono text-cyber-accent whitespace-nowrap">{cmd}</dt>
            <dd className="text-cyber-muted">{desc}</dd>
          </div>
        ))}
      </dl>
    </div>
  </div>
);

export default HuntHelp;
