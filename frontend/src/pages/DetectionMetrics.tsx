import React, { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { formatDistanceToNow, parseISO } from 'date-fns';
import { Gauge, AlertTriangle, BellOff, ArrowUpDown, Volume2, Clock, Target, RefreshCw } from 'lucide-react';
import { getDetectionMetrics } from '../api/detections';
import { SeverityBadge } from '../components/shared/SeverityBadge';
import { TableSkeleton } from '../components/shared/LoadingSpinner';
import { SourceBadge } from '../components/rules/RuleTools';
import type { RuleMetric } from '../types';

type SortKey = 'name' | 'alerts' | 'open' | 'false_positive_rate' | 'mean_time_to_triage_min'
  | 'mean_time_to_resolve_min' | 'suppressed' | 'last_triggered';

const closedCount = (r: RuleMetric) => (r.by_status.resolved ?? 0) + (r.by_status.false_positive ?? 0);
const isNoisy = (r: RuleMetric) => (r.false_positive_rate ?? 0) >= 0.5 && closedCount(r) >= 3;
const isSilent = (r: RuleMetric) => r.enabled && r.alerts === 0;

const fmtMin = (m: number | null) => {
  if (m == null) return '—';
  if (m < 60) return `${m.toFixed(1)} min`;
  if (m < 1440) return `${(m / 60).toFixed(1)} h`;
  return `${(m / 1440).toFixed(1)} d`;
};
const fmtPct = (v: number | null) => (v == null ? '—' : `${Math.round(v * 100)}%`);

const Tile: React.FC<{ label: string; value: React.ReactNode; sub?: string; icon: React.ReactNode }> = ({ label, value, sub, icon }) => (
  <div className="cyber-card p-4">
    <div className="flex items-center gap-2 text-xs text-cyber-muted mb-1">{icon}{label}</div>
    <div className="text-2xl font-bold text-cyber-text tabular-nums">{value}</div>
    {sub && <div className="text-[11px] text-cyber-muted mt-0.5">{sub}</div>}
  </div>
);

const DetectionMetrics: React.FC = () => {
  const [days, setDays] = useState(30);
  const [sort, setSort] = useState<{ key: SortKey; dir: 1 | -1 }>({ key: 'alerts', dir: -1 });
  const [filter, setFilter] = useState<'all' | 'noisy' | 'silent'>('all');

  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['detection-metrics', days],
    queryFn: () => getDetectionMetrics(days),
    refetchInterval: 60_000,
  });

  const rows = useMemo(() => {
    let list = data?.rules ?? [];
    if (filter === 'noisy') list = list.filter(isNoisy);
    if (filter === 'silent') list = list.filter(isSilent);
    const { key, dir } = sort;
    return [...list].sort((a, b) => {
      const av = a[key];
      const bv = b[key];
      if (av == null && bv == null) return 0;
      if (av == null) return 1;
      if (bv == null) return -1;
      if (typeof av === 'string' && typeof bv === 'string') return av.localeCompare(bv) * dir;
      return ((av as number) - (bv as number)) * dir;
    });
  }, [data, sort, filter]);

  const noisy = data?.rules.filter(isNoisy).length ?? 0;
  const s = data?.summary;

  const Th: React.FC<{ k: SortKey; label: string; right?: boolean }> = ({ k, label, right }) => (
    <th className={`px-3 py-3 text-xs font-medium text-cyber-muted uppercase tracking-wider ${right ? 'text-right' : 'text-left'}`}>
      <button
        onClick={() => setSort((p) => ({ key: k, dir: p.key === k ? ((-p.dir) as 1 | -1) : k === 'name' ? 1 : -1 }))}
        className={`inline-flex items-center gap-1 hover:text-cyber-text ${sort.key === k ? 'text-cyber-text' : ''}`}
      >
        {label}<ArrowUpDown className="w-3 h-3" />
      </button>
    </th>
  );

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-2xl font-bold text-cyber-text flex items-center gap-2">
            <Gauge className="w-6 h-6 text-cyber-accent" /> Detection Metrics
          </h1>
          <p className="text-sm text-cyber-muted mt-1">Alert volume, false-positive rate and time to triage per rule</p>
        </div>
        <div className="flex items-center gap-2">
          <div className="flex rounded-md border border-cyber-border overflow-hidden">
            {[7, 30, 90].map((d) => (
              <button key={d} onClick={() => setDays(d)}
                className={`px-3 py-1.5 text-xs font-medium ${days === d ? 'bg-cyber-accent/15 text-cyber-accent' : 'text-cyber-muted hover:text-cyber-text'}`}>
                {d}d
              </button>
            ))}
          </div>
          <button onClick={() => refetch()} disabled={isFetching} className="cyber-btn-secondary">
            <RefreshCw className={`w-4 h-4 ${isFetching ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <Tile icon={<AlertTriangle className="w-3.5 h-3.5" />} label="Alerts" value={s?.alerts ?? '—'}
          sub={s ? `${s.rules_firing} of ${s.rules_enabled} enabled rules fired` : undefined} />
        <Tile icon={<Target className="w-3.5 h-3.5" />} label="False-positive rate" value={fmtPct(s?.false_positive_rate ?? null)}
          sub="of alerts closed by an analyst" />
        <Tile icon={<Clock className="w-3.5 h-3.5" />} label="Mean time to triage" value={fmtMin(s?.mean_time_to_triage_min ?? null)}
          sub="created → first status change" />
        <Tile icon={<Volume2 className="w-3.5 h-3.5" />} label="Noisy rules" value={noisy} sub="FP rate ≥ 50% with ≥ 3 closed" />
        <Tile icon={<BellOff className="w-3.5 h-3.5" />} label="Silent enabled rules" value={s?.silent_enabled_rules ?? '—'}
          sub={`no alerts in ${days} days`} />
      </div>

      <div className="flex items-center gap-2 text-xs">
        {(['all', 'noisy', 'silent'] as const).map((f) => (
          <button key={f} onClick={() => setFilter(f)}
            className={`px-3 py-1 rounded-full border ${filter === f ? 'border-cyber-accent text-cyber-accent bg-cyber-accent/10' : 'border-cyber-border text-cyber-muted hover:text-cyber-text'}`}>
            {f === 'all' ? 'All rules' : f === 'noisy' ? 'Noisy' : 'Silent'}
          </button>
        ))}
        {s && s.alerts_without_rule > 0 && (
          <span className="ml-auto text-cyber-muted">{s.alerts_without_rule} alert(s) from deleted rules not shown</span>
        )}
      </div>

      <div className="cyber-card overflow-hidden">
        {isLoading ? <TableSkeleton rows={8} cols={8} /> : isError ? (
          <div className="p-6 text-cyber-danger text-sm">{(error as Error).message}</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[1000px]">
              <thead>
                <tr className="border-b border-cyber-border bg-cyber-bg/30">
                  <Th k="name" label="Rule" />
                  <Th k="alerts" label="Alerts" right />
                  <Th k="open" label="Open" right />
                  <Th k="false_positive_rate" label="FP rate" right />
                  <Th k="mean_time_to_triage_min" label="Triage" right />
                  <Th k="mean_time_to_resolve_min" label="Resolve" right />
                  <Th k="suppressed" label="Suppressed" right />
                  <Th k="last_triggered" label="Last triggered" />
                </tr>
              </thead>
              <tbody className="divide-y divide-cyber-border/30">
                {rows.map((r) => {
                  const noisyRow = isNoisy(r);
                  const silentRow = isSilent(r);
                  return (
                    <tr key={r.rule_id} className={`table-row-hover ${noisyRow ? 'bg-orange-900/10' : ''} ${!r.enabled ? 'opacity-50' : ''}`}>
                      <td className="px-3 py-2.5">
                        <div className="flex items-center gap-2">
                          <SeverityBadge severity={r.severity} size="sm" />
                          <span className="text-sm text-cyber-text">{r.name}</span>
                          <SourceBadge source={r.source} />
                          {noisyRow && <span className="text-[10px] px-1.5 py-0.5 rounded-sm bg-orange-900/40 text-orange-400 border border-orange-700/40">noisy</span>}
                          {silentRow && <span className="text-[10px] px-1.5 py-0.5 rounded-sm bg-cyber-border/40 text-cyber-muted">silent</span>}
                        </div>
                        {r.mitre_technique && <div className="text-[10px] font-mono text-purple-400 mt-0.5">{r.mitre_technique}</div>}
                      </td>
                      <td className="px-3 py-2.5 text-right font-mono text-sm text-cyber-text">
                        {r.alerts}{r.hits > r.alerts && <span className="text-cyber-muted text-[10px]"> ({r.hits} hits)</span>}
                      </td>
                      <td className="px-3 py-2.5 text-right font-mono text-sm text-cyber-text">{r.open}</td>
                      <td className={`px-3 py-2.5 text-right font-mono text-sm ${noisyRow ? 'text-orange-400 font-semibold' : 'text-cyber-text'}`}>
                        {fmtPct(r.false_positive_rate)}
                        {closedCount(r) > 0 && <span className="text-cyber-muted text-[10px]"> /{closedCount(r)}</span>}
                      </td>
                      <td className="px-3 py-2.5 text-right font-mono text-xs text-cyber-text">{fmtMin(r.mean_time_to_triage_min)}</td>
                      <td className="px-3 py-2.5 text-right font-mono text-xs text-cyber-text">{fmtMin(r.mean_time_to_resolve_min)}</td>
                      <td className="px-3 py-2.5 text-right font-mono text-sm text-cyber-muted">{r.suppressed || '—'}</td>
                      <td className="px-3 py-2.5 text-xs text-cyber-muted">
                        {r.last_triggered ? formatDistanceToNow(parseISO(r.last_triggered), { addSuffix: true }) : 'never'}
                      </td>
                    </tr>
                  );
                })}
                {rows.length === 0 && (
                  <tr><td colSpan={8} className="text-center text-sm text-cyber-muted py-10">No rules match this filter.</td></tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default DetectionMetrics;
