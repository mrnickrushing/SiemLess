import React, { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  Shield,
  AlertTriangle,
  Download,
  ExternalLink,
  X,
  CheckCircle2,
  FlaskConical,
  Target,
  Layers,
  Activity,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { getAlerts } from '../api/alerts';
import { getAttackCoverage, getNavigatorLayer, type PlatformFilter } from '../api/attack';
import { SeverityBadge } from '../components/shared/SeverityBadge';
import { downloadText } from '../utils/download';
import type {
  Alert,
  AttackCoverage,
  CoverageRule,
  CoverageStatus,
  CoverageTactic,
  CoverageTechnique,
  Severity,
} from '../types';

// ─── Styling ───────────────────────────────────────────────────────────────

const STATUS_CELL: Record<CoverageStatus, string> = {
  covered: 'bg-emerald-600/80 border-emerald-500 text-white',
  partial: 'bg-emerald-900/50 border-emerald-700/70 text-emerald-200',
  disabled: 'bg-slate-600/40 border-slate-500/60 text-slate-200',
  gap: 'bg-cyber-bg/40 border-cyber-border/30 text-cyber-muted',
};

const STATUS_DOT: Record<CoverageStatus, string> = {
  covered: 'bg-emerald-500',
  partial: 'bg-emerald-800 ring-1 ring-emerald-500',
  disabled: 'bg-slate-500',
  gap: 'bg-cyber-border',
};

const STATUS_LABEL: Record<CoverageStatus, string> = {
  covered: 'Covered',
  partial: 'Sub-techniques covered',
  disabled: 'Only disabled rules',
  gap: 'Gap',
};

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: 'bg-red-600/80 border-red-500 text-white',
  high: 'bg-orange-600/80 border-orange-500 text-white',
  medium: 'bg-yellow-600/80 border-yellow-500 text-white',
  low: 'bg-blue-600/60 border-blue-500 text-white',
  info: 'bg-cyan-600/60 border-cyan-500 text-white',
};

const SEVERITY_DOT: Record<Severity, string> = {
  critical: 'bg-red-500',
  high: 'bg-orange-500',
  medium: 'bg-yellow-500',
  low: 'bg-blue-500',
  info: 'bg-cyan-500',
};

const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

const PLATFORMS: { key: PlatformFilter; label: string }[] = [
  { key: 'all', label: 'All platforms' },
  { key: 'cloud_identity', label: 'Cloud & identity' },
  { key: 'endpoint', label: 'Endpoint' },
  { key: 'network', label: 'Network' },
];

// ─── Small pieces ──────────────────────────────────────────────────────────

const StatTile: React.FC<{ label: string; value: React.ReactNode; sub?: string; icon: React.ReactNode }> = ({
  label, value, sub, icon,
}) => (
  <div className="cyber-card p-4">
    <div className="flex items-center gap-2 text-xs text-cyber-muted mb-1">{icon}{label}</div>
    <div className="text-2xl font-bold text-cyber-text tabular-nums">{value}</div>
    {sub && <div className="text-[11px] text-cyber-muted mt-0.5">{sub}</div>}
  </div>
);

const RuleRow: React.FC<{ rule: CoverageRule }> = ({ rule }) => (
  <div className="flex items-center gap-2 text-xs py-1.5">
    <span className={`w-2 h-2 rounded-full flex-shrink-0 ${rule.enabled ? 'bg-emerald-500' : 'bg-slate-500'}`}
      title={rule.enabled ? 'Enabled' : 'Disabled'} />
    <span className={`flex-1 truncate ${rule.enabled ? 'text-cyber-text' : 'text-cyber-muted line-through'}`}>{rule.name}</span>
    {rule.tested && (
      <span className="flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded bg-emerald-900/30 text-emerald-400 border border-emerald-700/30"
        title="Has positive and negative test cases in the detection library">
        <FlaskConical className="w-2.5 h-2.5" />tested
      </span>
    )}
    {rule.source && (
      <span className="text-[10px] px-1.5 py-0.5 rounded bg-cyber-border/40 text-cyber-muted font-mono">{rule.source}</span>
    )}
    {rule.severity && <SeverityBadge severity={rule.severity} size="sm" />}
  </div>
);

const TechniquePanel: React.FC<{ tech: CoverageTechnique; tactic: CoverageTactic; onClose: () => void }> = ({
  tech, tactic, onClose,
}) => {
  const coveredSubs = tech.subtechniques.filter((s) => s.status === 'covered').length;
  return (
    <div className="fixed inset-0 z-50 flex">
      <div className="flex-1 bg-black/50 backdrop-blur-sm" onClick={onClose} />
      <div className="w-full max-w-lg bg-cyber-card border-l border-cyber-border flex flex-col shadow-2xl animate-fade-in">
        <div className="flex items-start justify-between px-5 py-4 border-b border-cyber-border">
          <div>
            <div className="text-[11px] font-mono text-cyber-muted">{tactic.name} · {tech.id}</div>
            <h2 className="text-base font-semibold text-cyber-text">{tech.name}</h2>
            <div className="flex items-center gap-2 mt-1.5 text-xs">
              <span className={`w-2.5 h-2.5 rounded-sm ${STATUS_DOT[tech.status]}`} />
              <span className="text-cyber-muted">{STATUS_LABEL[tech.status]}</span>
              {tech.alerts > 0 && (
                <span className="flex items-center gap-1 text-orange-400"><AlertTriangle className="w-3 h-3" />{tech.alerts} alert(s) in window</span>
              )}
            </div>
          </div>
          <button onClick={onClose} className="p-1.5 rounded text-cyber-muted hover:text-cyber-text hover:bg-cyber-border/40">
            <X className="w-5 h-5" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {tech.url && (
            <a href={tech.url} target="_blank" rel="noreferrer"
              className="inline-flex items-center gap-1.5 text-xs text-cyber-accent hover:underline">
              View on attack.mitre.org <ExternalLink className="w-3 h-3" />
            </a>
          )}
          {tech.platforms && tech.platforms.length > 0 && (
            <div className="flex flex-wrap gap-1">
              {tech.platforms.map((p) => (
                <span key={p} className="text-[10px] px-1.5 py-0.5 rounded bg-cyber-border/40 text-cyber-muted">{p}</span>
              ))}
            </div>
          )}
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-cyber-muted mb-1">
              Rules mapped to {tech.id}
            </h3>
            {tech.rules.length === 0 ? (
              <p className="text-xs text-cyber-muted">No rule maps to the parent technique directly.</p>
            ) : (
              <div className="divide-y divide-cyber-border/30">{tech.rules.map((r) => <RuleRow key={r.id} rule={r} />)}</div>
            )}
          </div>
          {tech.subtechniques.length > 0 && (
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-cyber-muted mb-2">
                Sub-techniques ({coveredSubs}/{tech.subtechniques.length} covered)
              </h3>
              <div className="space-y-2">
                {tech.subtechniques.map((s) => (
                  <div key={s.id} className="border border-cyber-border/40 rounded-md px-3 py-2">
                    <div className="flex items-center gap-2 text-xs">
                      <span className={`w-2 h-2 rounded-sm ${STATUS_DOT[s.status]}`} />
                      <span className="font-mono text-cyber-muted">{s.id}</span>
                      <span className="text-cyber-text flex-1 truncate">{s.name}</span>
                      {s.alerts > 0 && <span className="text-orange-400 text-[10px]">{s.alerts} alerts</span>}
                    </div>
                    {s.rules.length > 0 && (
                      <div className="mt-1 pl-4 divide-y divide-cyber-border/20">{s.rules.map((r) => <RuleRow key={r.id} rule={r} />)}</div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
          {tech.status === 'gap' && (
            <div className="text-xs text-cyber-muted bg-cyber-bg/50 border border-cyber-border/50 rounded-lg p-3">
              No detection yet. Import a community Sigma rule for {tech.id} from the{' '}
              <Link to="/rules" className="text-cyber-accent hover:underline">Detection Rules</Link> page, or write one in
              <code className="font-mono"> backend/detections/rules</code> with test cases.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

// ─── Coverage tab ──────────────────────────────────────────────────────────

const TechniqueCell = React.memo<{ tech: CoverageTechnique; onClick: () => void }>(({ tech, onClick }) => {
  const coveredSubs = tech.subtechniques.filter((s) => s.status === 'covered').length;
  return (
    <button
      type="button"
      onClick={onClick}
      title={`${tech.id} ${tech.name} — ${STATUS_LABEL[tech.status]}${tech.rule_count ? ` · ${tech.rule_count} rule(s)` : ''}`}
      className={`w-full text-left px-1.5 py-1 rounded border text-[10px] leading-tight transition-all hover:brightness-125 ${STATUS_CELL[tech.status]}`}
    >
      <div className="flex items-center justify-between gap-1">
        <span className="font-mono opacity-75">{tech.id}</span>
        <span className="flex items-center gap-1">
          {tech.alerts > 0 && <AlertTriangle className="w-2.5 h-2.5 text-orange-300" />}
          {tech.rule_count > 0 && <span className="font-bold">{tech.rule_count}</span>}
        </span>
      </div>
      <div className="truncate">{tech.name}</div>
      {tech.subtechniques.length > 0 && coveredSubs > 0 && (
        <div className="opacity-80">{coveredSubs}/{tech.subtechniques.length} sub</div>
      )}
    </button>
  );
});
TechniqueCell.displayName = 'TechniqueCell';

const CoverageView: React.FC<{
  data: AttackCoverage | undefined;
  isLoading: boolean;
  platform: PlatformFilter;
  setPlatform: (p: PlatformFilter) => void;
}> = ({ data, isLoading, platform, setPlatform }) => {
  const [gapsOnly, setGapsOnly] = useState(false);
  const [selected, setSelected] = useState<{ tech: CoverageTechnique; tactic: CoverageTactic } | null>(null);

  const tactics = useMemo(() => {
    if (!data) return [];
    if (!gapsOnly) return data.tactics;
    return data.tactics.map((t) => ({ ...t, techniques: t.techniques.filter((x) => x.status === 'gap') }));
  }, [data, gapsOnly]);

  const downloadLayer = async () => {
    try {
      const layer = await getNavigatorLayer();
      downloadText(JSON.stringify(layer, null, 2), 'siemless-attack-coverage.json', 'application/json');
      toast.success('Layer downloaded — open it in ATT&CK Navigator');
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const s = data?.summary;
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <StatTile icon={<Target className="w-3.5 h-3.5" />} label="Technique coverage"
          value={s ? `${s.coverage_pct}%` : '—'} sub="top-level techniques with an enabled rule" />
        <StatTile icon={<CheckCircle2 className="w-3.5 h-3.5" />} label="Covered / total"
          value={s ? `${s.covered_techniques} / ${s.total_techniques}` : '—'}
          sub={s ? `${s.by_status.disabled ?? 0} only covered by disabled rules` : undefined} />
        <StatTile icon={<Layers className="w-3.5 h-3.5" />} label="Rules mapped" value={s?.rules_mapped ?? '—'}
          sub="rules with an ATT&CK technique" />
        <StatTile icon={<Activity className="w-3.5 h-3.5" />} label="Techniques with alerts"
          value={s?.techniques_with_alerts ?? '—'} sub="last 30 days" />
      </div>

      <div className="flex items-center gap-3 flex-wrap">
        <div className="flex rounded-md border border-cyber-border overflow-hidden">
          {PLATFORMS.map((p) => (
            <button key={p.key} onClick={() => setPlatform(p.key)}
              className={`px-3 py-1.5 text-xs font-medium transition-colors ${
                platform === p.key ? 'bg-cyber-accent/15 text-cyber-accent' : 'text-cyber-muted hover:text-cyber-text'
              }`}>
              {p.label}
            </button>
          ))}
        </div>
        <label className="flex items-center gap-2 text-xs text-cyber-muted cursor-pointer select-none">
          <input type="checkbox" checked={gapsOnly} onChange={(e) => setGapsOnly(e.target.checked)} className="accent-emerald-500" />
          Gaps only
        </label>
        <div className="flex items-center gap-3 text-[11px] text-cyber-muted flex-wrap">
          {(Object.keys(STATUS_LABEL) as CoverageStatus[]).map((st) => (
            <span key={st} className="flex items-center gap-1.5">
              <span className={`w-2.5 h-2.5 rounded-sm ${STATUS_DOT[st]}`} />{STATUS_LABEL[st]}
            </span>
          ))}
        </div>
        <button onClick={downloadLayer} className="cyber-btn-secondary text-xs flex items-center gap-1.5 ml-auto">
          <Download className="w-3.5 h-3.5" /> Navigator layer
        </button>
      </div>

      {isLoading || !data ? (
        <div className="flex gap-2 overflow-hidden">
          {Array.from({ length: 8 }).map((_, i) => <div key={i} className="cyber-card w-40 h-96 animate-pulse flex-shrink-0" />)}
        </div>
      ) : (
        <div className="overflow-x-auto pb-2">
          <div className="flex gap-2 min-w-max">
            {tactics.map((tactic) => (
              <div key={tactic.id} className="w-40 flex-shrink-0 cyber-card flex flex-col">
                <div className="px-2 py-2 border-b border-cyber-border">
                  <div className="text-[10px] font-mono text-cyber-muted">{tactic.id}</div>
                  <div className="text-xs font-semibold text-cyber-text leading-tight">{tactic.name}</div>
                  <div className="flex items-center justify-between text-[10px] text-cyber-muted mt-1">
                    <span>{tactic.covered}/{tactic.total}</span>
                    <span>{tactic.coverage_pct}%</span>
                  </div>
                  <div className="h-1 rounded-full bg-cyber-border/50 mt-1 overflow-hidden">
                    <div className="h-full bg-emerald-500" style={{ width: `${tactic.coverage_pct}%` }} />
                  </div>
                </div>
                <div className="p-1.5 flex flex-col gap-1">
                  {tactic.techniques.map((tech) => (
                    <TechniqueCell key={tech.id} tech={tech} onClick={() => setSelected({ tech, tactic })} />
                  ))}
                  {tactic.techniques.length === 0 && (
                    <div className="text-[10px] text-cyber-muted text-center py-3">No gaps</div>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {data && Object.keys(data.unknown_techniques || {}).length > 0 && (
        <div className="text-xs text-yellow-400 bg-yellow-900/10 border border-yellow-700/30 rounded-lg p-3">
          Rules reference technique IDs that are not in ATT&CK {data.attack_version}:{' '}
          {Object.entries(data.unknown_techniques).map(([t, rules]) => `${t} (${rules.join(', ')})`).join('; ')}
        </div>
      )}

      {data?.attribution && (
        <p className="text-[10px] text-cyber-muted/70">
          {data.attribution}{data.attack_version ? ` · ATT&CK v${data.attack_version}` : ''}
        </p>
      )}

      {selected && <TechniquePanel tech={selected.tech} tactic={selected.tactic} onClose={() => setSelected(null)} />}
    </div>
  );
};

// ─── Live alerts tab ───────────────────────────────────────────────────────

type TechniqueHit = { count: number; maxSeverity: Severity; alerts: Alert[] };

const AlertsView: React.FC<{ data: AttackCoverage | undefined }> = ({ data: coverage }) => {
  const { data, isLoading } = useQuery({
    queryKey: ['mitre-alerts'],
    queryFn: () => getAlerts({ page_size: 100, page: 1 }),
    refetchInterval: 60_000,
  });
  const alerts = useMemo(() => data?.items ?? [], [data]);

  const hitMap = useMemo<Map<string, TechniqueHit>>(() => {
    const map = new Map<string, TechniqueHit>();
    for (const alert of alerts) {
      if (!alert.mitre_technique) continue;
      const id = alert.mitre_technique.trim().toUpperCase();
      const keys = new Set([id, id.split('.')[0]]);
      for (const key of keys) {
        const sev = (alert.severity ?? 'low') as Severity;
        const existing = map.get(key);
        if (!existing) map.set(key, { count: 1, maxSeverity: sev, alerts: [alert] });
        else map.set(key, {
          count: existing.count + 1,
          maxSeverity: RANK[sev] > RANK[existing.maxSeverity] ? sev : existing.maxSeverity,
          alerts: [...existing.alerts, alert],
        });
      }
    }
    return map;
  }, [alerts]);

  const totalHits = alerts.filter((a) => a.mitre_technique).length;
  const tactics = coverage?.tactics ?? [];

  return (
    <div className="space-y-5">
      <div className="flex items-center gap-4 text-xs text-cyber-muted flex-wrap">
        <span className="font-medium">Severity:</span>
        {(['critical', 'high', 'medium', 'low'] as Severity[]).map((s) => (
          <span key={s} className="flex items-center gap-1.5">
            <span className={`w-2.5 h-2.5 rounded-sm ${SEVERITY_DOT[s]}`} />{s.charAt(0).toUpperCase() + s.slice(1)}
          </span>
        ))}
        <span className="ml-auto"><span className="text-cyber-text font-semibold">{totalHits}</span> recent alerts with a technique</span>
      </div>

      {isLoading || !coverage ? (
        <div className="flex gap-2 overflow-hidden">
          {Array.from({ length: 8 }).map((_, i) => <div key={i} className="cyber-card w-40 h-72 animate-pulse flex-shrink-0" />)}
        </div>
      ) : (
        <div className="overflow-x-auto pb-2">
          <div className="flex gap-2 min-w-max">
            {tactics.map((tactic) => {
              const hits = tactic.techniques.map((t) => hitMap.get(t.id)).filter(Boolean) as TechniqueHit[];
              const count = hits.reduce((n, h) => n + h.count, 0);
              const maxSev = hits.reduce<Severity>((m, h) => (RANK[h.maxSeverity] > RANK[m] ? h.maxSeverity : m), 'low');
              return (
                <div key={tactic.id} className={`w-40 flex-shrink-0 cyber-card flex flex-col ${count ? 'border-cyber-accent/40' : ''}`}>
                  <div className="px-2 py-2 border-b border-cyber-border flex items-center justify-between">
                    <div>
                      <div className="text-[10px] font-mono text-cyber-muted">{tactic.id}</div>
                      <div className="text-xs font-semibold text-cyber-text leading-tight">{tactic.name}</div>
                    </div>
                    {count > 0 && (
                      <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded-full ${SEVERITY_COLORS[maxSev]}`}>{count}</span>
                    )}
                  </div>
                  <div className="p-1.5 flex flex-col gap-1">
                    {tactic.techniques.map((tech) => {
                      const hit = hitMap.get(tech.id);
                      return (
                        <div key={tech.id}
                          title={hit ? `${hit.count} alert(s) — ${hit.maxSeverity}` : tech.name}
                          className={`px-1.5 py-1 rounded text-[10px] border leading-tight ${
                            hit ? `${SEVERITY_COLORS[hit.maxSeverity]} font-semibold` : 'bg-cyber-bg/40 border-cyber-border/30 text-cyber-muted'
                          }`}>
                          <div className="font-mono opacity-70">{tech.id}</div>
                          <div className="truncate">{tech.name}</div>
                          {hit && <div className="flex items-center gap-1"><AlertTriangle className="w-2.5 h-2.5" />{hit.count}</div>}
                        </div>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {totalHits > 0 ? (
        <div className="cyber-card">
          <div className="px-5 py-3 border-b border-cyber-border">
            <h2 className="text-sm font-semibold text-cyber-text">Recent mapped alerts</h2>
          </div>
          <div className="divide-y divide-cyber-border">
            {alerts.filter((a) => a.mitre_technique).slice(0, 10).map((alert) => (
              <div key={alert.id} className="px-5 py-3 flex items-center gap-3 text-sm">
                <SeverityBadge severity={alert.severity} />
                <span className="flex-1 truncate text-cyber-text">{alert.title}</span>
                <span className="font-mono text-[11px] text-cyber-muted bg-cyber-bg/60 px-2 py-0.5 rounded">{alert.mitre_technique}</span>
                {alert.mitre_tactic && <span className="text-[11px] text-cyber-muted hidden lg:block">{alert.mitre_tactic}</span>}
              </div>
            ))}
          </div>
        </div>
      ) : !isLoading && (
        <div className="cyber-card flex flex-col items-center justify-center py-12 text-center">
          <Shield className="w-10 h-10 text-cyber-muted mb-3" />
          <div className="text-cyber-text font-medium">No mapped alerts</div>
          <div className="text-cyber-muted text-sm mt-1">Alerts from rules with an ATT&amp;CK technique appear here.</div>
        </div>
      )}
    </div>
  );
};

// ─── Page ──────────────────────────────────────────────────────────────────

const MitreMatrix: React.FC = () => {
  const [tab, setTab] = useState<'coverage' | 'alerts'>('coverage');
  const [platform, setPlatform] = useState<PlatformFilter>('all');

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ['attack-coverage', platform],
    queryFn: () => getAttackCoverage(platform),
    staleTime: 60_000,
  });

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-2xl font-bold text-cyber-text flex items-center gap-2">
            <Shield className="w-6 h-6 text-cyber-accent" />
            MITRE ATT&amp;CK
          </h1>
          <p className="text-sm text-cyber-muted mt-1">
            Which Enterprise techniques your rules detect, where the gaps are, and what is firing
          </p>
        </div>
        <div className="flex rounded-md border border-cyber-border overflow-hidden">
          {([['coverage', 'Detection coverage'], ['alerts', 'Live alerts']] as const).map(([k, label]) => (
            <button key={k} onClick={() => setTab(k)}
              className={`px-4 py-2 text-sm font-medium transition-colors ${
                tab === k ? 'bg-cyber-accent/15 text-cyber-accent' : 'text-cyber-muted hover:text-cyber-text'
              }`}>
              {label}
            </button>
          ))}
        </div>
      </div>

      {isError && (
        <div className="cyber-card p-4 text-sm text-cyber-danger flex items-center gap-2">
          <AlertTriangle className="w-4 h-4" />{(error as Error).message}
        </div>
      )}

      {tab === 'coverage'
        ? <CoverageView data={data} isLoading={isLoading} platform={platform} setPlatform={setPlatform} />
        : <AlertsView data={data} />}
    </div>
  );
};

export default MitreMatrix;
