import React, { useState, useEffect } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { format, parseISO } from 'date-fns';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from 'recharts';
import {
  Bell,
  ChevronDown,
  X,
  User,
  Server,
  Shield,
  Clock,
  Hash,
  AlertTriangle,
  RefreshCw,
  TrendingUp,
  Briefcase,
  Link2,
  Sparkles,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { getAIStatus, getTriageRuns, triageAlertWithAI } from '../api/ai';
import { useCopilot, useCopilotSelection } from '../context/CopilotContext';
import { getAlerts, getAlert, updateAlert, getRelatedAlerts, createCaseFromAlert } from '../api/alerts';
import { useReadOnly } from '../context/AuthContext';
import { getTriageReports, decideTriage } from '../api/agent';
import { TriageCard } from '../components/agent/AgentWidgets';
import { getAlertTimeline } from '../api/stats';
import { SeverityBadge } from '../components/shared/SeverityBadge';
import { StatusBadge } from '../components/shared/StatusBadge';
import { TableSkeleton, LoadingSpinner } from '../components/shared/LoadingSpinner';
import EmptyState from '../components/shared/EmptyState';
import Pagination from '../components/shared/Pagination';
import type { Alert, AlertFilters, AlertStatus, Severity, AlertUpdateData } from '../types';

const STATUSES: AlertStatus[] = ['open', 'investigating', 'resolved', 'false_positive'];
const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#ff3b3b',
  high: '#ff8c00',
  medium: '#ffd700',
  low: '#4a9eff',
};

const RelatedAlerts: React.FC<{ alertId: string }> = ({ alertId }) => {
  const readOnly = useReadOnly();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { data, isLoading, isError } = useQuery({
    queryKey: ['alert-related', alertId],
    queryFn: () => getRelatedAlerts(alertId, 24),
    retry: false,
  });
  const caseMutation = useMutation({
    mutationFn: () => createCaseFromAlert(alertId, { hours: 24 }),
    onSuccess: (res) => {
      toast.success(`Case created with ${res.linked_alert_ids.length} alert(s)`);
      qc.invalidateQueries({ queryKey: ['cases'] });
      navigate('/cases');
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const related = data?.related ?? [];
  return (
    <div className="border-t border-cyber-border pt-4">
      <div className="flex items-center justify-between mb-3">
        <h4 className="text-sm font-semibold text-cyber-text flex items-center gap-2">
          <Link2 className="w-4 h-4 text-cyber-muted" /> Related alerts (24h)
        </h4>
        {!readOnly && (
          <button onClick={() => caseMutation.mutate()} disabled={caseMutation.isPending}
            className="cyber-btn-secondary text-xs flex items-center gap-1.5">
            <Briefcase className="w-3.5 h-3.5" />
            {caseMutation.isPending ? 'Creating…' : 'Create case from related alerts'}
          </button>
        )}
      </div>
      {isLoading ? <LoadingSpinner size="sm" /> : isError ? (
        <p className="text-xs text-cyber-muted">Related alerts are unavailable.</p>
      ) : related.length === 0 ? (
        <p className="text-xs text-cyber-muted">No other alerts share this alert&apos;s IPs or users in the last 24 hours.</p>
      ) : (
        <div className="space-y-1.5">
          {related.map((r) => (
            <div key={r.id} className="flex items-center gap-2 text-xs bg-cyber-bg/40 border border-cyber-border/40 rounded px-2.5 py-1.5">
              <SeverityBadge severity={r.severity} size="sm" />
              <span className="flex-1 truncate text-cyber-text">{r.title}</span>
              {r.mitre_technique && <span className="font-mono text-purple-400">{r.mitre_technique}</span>}
              <StatusBadge status={r.status} size="sm" />
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

const AlertTriageDraft: React.FC<{ alertId: string }> = ({ alertId }) => {
  const readOnly = useReadOnly();
  const qc = useQueryClient();
  const { data } = useQuery({
    queryKey: ['agent-triage', 'alert', alertId],
    queryFn: () => getTriageReports({ alert_id: alertId, limit: 5 }),
    retry: false,
  });
  const decide = useMutation({
    mutationFn: ({ id, decision, note }: { id: string; decision: 'accept' | 'discard'; note: string }) => decideTriage(id, decision, note),
    onSuccess: (r) => {
      toast.success(`Triage ${r.status}`);
      qc.invalidateQueries({ queryKey: ['agent-triage'] });
      qc.invalidateQueries({ queryKey: ['alert', alertId] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const latest = data?.[0];
  if (!latest) return null;
  return (
    <div className="border-t border-cyber-border pt-4">
      <h4 className="text-sm font-semibold text-cyber-text mb-3">AI triage</h4>
      <TriageCard report={latest} busy={decide.isPending}
        onDecide={readOnly ? undefined : (decision, note) => decide.mutate({ id: latest.id, decision, note })} />
    </div>
  );
};

const RUN_STYLE: Record<string, string> = {
  queued: 'text-cyber-muted', running: 'text-cyber-accent animate-pulse', completed: 'text-emerald-400',
  failed: 'text-red-400', refused: 'text-amber-400', cancelled: 'text-cyber-muted', skipped_budget: 'text-amber-400',
};

/** On-demand AI triage + the run log (tokens, cost, latency, failures) for this alert. */
const AlertAITriage: React.FC<{ alertId: string }> = ({ alertId }) => {
  const readOnly = useReadOnly();
  const qc = useQueryClient();
  const { ask } = useCopilot();
  const { data: status } = useQuery({ queryKey: ['ai', 'status'], queryFn: getAIStatus, staleTime: 60_000, retry: false });
  const { data: runs } = useQuery({
    queryKey: ['ai', 'triage-runs', alertId],
    queryFn: () => getTriageRuns(alertId, 5),
    retry: false,
    refetchInterval: (q) => ((q.state.data ?? []).some((r) => r.status === 'queued' || r.status === 'running') ? 3000 : false),
  });
  const prevActive = React.useRef(false);
  const active = (runs ?? []).some((r) => r.status === 'queued' || r.status === 'running');
  React.useEffect(() => {
    if (prevActive.current && !active) qc.invalidateQueries({ queryKey: ['agent-triage', 'alert', alertId] });
    prevActive.current = active;
  }, [active, alertId, qc]);
  const run = useMutation({
    mutationFn: () => triageAlertWithAI(alertId),
    onSuccess: () => { toast.success('AI triage queued'); qc.invalidateQueries({ queryKey: ['ai', 'triage-runs', alertId] }); },
    onError: (e: Error) => toast.error(e.message),
  });
  const configured = !!status?.configured && status.enabled;
  return (
    <div className="border-t border-cyber-border pt-4">
      <div className="flex items-center gap-2 mb-2">
        <h4 className="text-sm font-semibold text-cyber-text flex items-center gap-1.5"><Sparkles className="w-4 h-4 text-cyber-accent" />AI assist</h4>
        <div className="ml-auto flex gap-1.5">
          <button type="button" onClick={() => ask('Explain this alert: what happened, why it fired, and what should I check first?')}
            className="cyber-btn-secondary text-xs px-2.5 py-1">Explain</button>
          {!readOnly && (
            <button type="button" onClick={() => run.mutate()} disabled={!configured || run.isPending || active}
              title={configured ? `Runs ${status?.triage_model} as agent:ai-triage; output is a draft for you to accept or discard` : 'Needs ANTHROPIC_API_KEY on the server'}
              className="cyber-btn-primary text-xs px-2.5 py-1 disabled:opacity-40">
              {active ? 'Triaging…' : 'Triage with AI'}
            </button>
          )}
        </div>
      </div>
      {!configured && status && (
        <p className="text-[11px] text-cyber-muted">AI triage is off: no Anthropic API key is configured. The copilot still answers from the docs.</p>
      )}
      {(runs ?? []).length > 0 && (
        <div className="space-y-1 mt-2">
          {(runs ?? []).map((r) => (
            <div key={r.id} className="text-[11px] font-mono flex flex-wrap gap-x-3 gap-y-0.5 bg-cyber-bg/50 border border-cyber-border/50 rounded px-2 py-1.5">
              <span className={RUN_STYLE[r.status] ?? 'text-cyber-muted'}>{r.status}</span>
              <span className="text-cyber-muted">{r.trigger}</span>
              <span className="text-cyber-muted">{r.served_model || r.model}</span>
              <span className="text-cyber-muted">{r.tool_calls} tools</span>
              <span className="text-cyber-muted">{(r.input_tokens + r.output_tokens).toLocaleString()} tok</span>
              <span className="text-cyber-muted">${(r.cost_usd ?? 0).toFixed(4)}</span>
              {r.latency_ms != null && <span className="text-cyber-muted">{(r.latency_ms / 1000).toFixed(1)}s</span>}
              {r.error && <span className="w-full text-red-400 font-sans">{r.error}</span>}
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

const AlertDetailPanel: React.FC<{ alertId: string; onClose: () => void }> = ({ alertId, onClose }) => {
  useCopilotSelection({ alert_id: alertId });
  const readOnly = useReadOnly();
  const queryClient = useQueryClient();
  const [editStatus, setEditStatus] = useState<AlertStatus | ''>('');
  const [assignTo, setAssignTo] = useState('');
  const [notes, setNotes] = useState('');
  const [fpReason, setFpReason] = useState('');

  const { data: alert, isLoading, isError } = useQuery({
    queryKey: ['alert', alertId],
    queryFn: () => getAlert(alertId),
    enabled: !!alertId,
  });

  useEffect(() => {
    if (alert) {
      setEditStatus(alert.status);
      setAssignTo(alert.assigned_to || '');
      setNotes(alert.notes || '');
      setFpReason(alert.false_positive_reason || '');
    }
  }, [alert]);

  const mutation = useMutation({
    mutationFn: (data: AlertUpdateData) => updateAlert(alertId, data),
    onSuccess: () => {
      toast.success('Alert updated');
      queryClient.invalidateQueries({ queryKey: ['alerts'] });
      queryClient.invalidateQueries({ queryKey: ['alert', alertId] });
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const handleSave = () => {
    const updateData: AlertUpdateData = {};
    if (editStatus) updateData.status = editStatus as AlertStatus;
    if (assignTo) updateData.assigned_to = assignTo;
    if (notes) updateData.notes = notes;
    if (fpReason) updateData.false_positive_reason = fpReason;
    mutation.mutate(updateData);
  };

  const formatTs = (ts: string | null) => {
    if (!ts) return '—';
    try { return format(parseISO(ts), 'yyyy-MM-dd HH:mm:ss'); } catch { return ts; }
  };

  return (
    <div className="fixed inset-0 z-50 flex">
      <div className="flex-1 bg-black/50 backdrop-blur-sm" onClick={onClose} />
      <div className="w-full max-w-2xl bg-cyber-card border-l border-cyber-border flex flex-col shadow-2xl animate-fade-in">
        <div className="flex items-center justify-between px-6 py-4 border-b border-cyber-border flex-shrink-0">
          <h2 className="text-base font-semibold text-cyber-text">Alert Detail</h2>
          <button onClick={onClose} className="p-2 rounded text-cyber-muted hover:text-cyber-text hover:bg-cyber-border/40 transition-colors">
            <X className="w-5 h-5" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto">
          {isLoading && <div className="flex items-center justify-center py-20"><LoadingSpinner size="lg" /></div>}
          {isError && <div className="p-6 text-cyber-danger">Failed to load alert</div>}
          {alert && (
            <div className="p-6 space-y-6">
              <div>
                <h3 className="text-lg font-semibold text-cyber-text mb-2">{alert.title}</h3>
                <div className="flex items-center gap-2 flex-wrap">
                  <SeverityBadge severity={alert.severity} />
                  <StatusBadge status={alert.status} />
                  {alert.rule_name && (
                    <span className="text-xs text-cyber-muted bg-cyber-border/40 px-2 py-0.5 rounded font-mono">{alert.rule_name}</span>
                  )}
                </div>
              </div>
              {alert.description && (
                <p className="text-sm text-cyber-muted bg-cyber-bg/50 border border-cyber-border/50 rounded-lg p-3">{alert.description}</p>
              )}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="bg-cyber-bg/50 border border-cyber-border/50 rounded-lg p-3">
                  <div className="flex items-center gap-1.5 text-xs text-cyber-muted mb-1.5"><Clock className="w-3.5 h-3.5" />Created</div>
                  <p className="text-sm text-cyber-text font-mono">{formatTs(alert.created_at)}</p>
                </div>
                <div className="bg-cyber-bg/50 border border-cyber-border/50 rounded-lg p-3">
                  <div className="flex items-center gap-1.5 text-xs text-cyber-muted mb-1.5"><Hash className="w-3.5 h-3.5" />Events</div>
                  <p className="text-sm text-cyber-text font-semibold">{alert.event_count}</p>
                </div>
                {(alert.source_ips ?? []).length > 0 && (
                  <div className="bg-cyber-bg/50 border border-cyber-border/50 rounded-lg p-3">
                    <div className="flex items-center gap-1.5 text-xs text-cyber-muted mb-1.5"><Server className="w-3.5 h-3.5" />Source IPs</div>
                    <div className="space-y-0.5">{(alert.source_ips ?? []).map((ip) => <p key={ip} className="text-xs text-cyber-accent font-mono">{ip}</p>)}</div>
                  </div>
                )}
                {(alert.affected_users ?? []).length > 0 && (
                  <div className="bg-cyber-bg/50 border border-cyber-border/50 rounded-lg p-3">
                    <div className="flex items-center gap-1.5 text-xs text-cyber-muted mb-1.5"><User className="w-3.5 h-3.5" />Affected Users</div>
                    <div className="space-y-0.5">{(alert.affected_users ?? []).map((u) => <p key={u} className="text-xs text-cyber-text font-mono">{u}</p>)}</div>
                  </div>
                )}
              </div>
              {(alert.mitre_tactic || alert.mitre_technique) && (
                <div className="bg-cyber-bg/50 border border-cyber-border/50 rounded-lg p-3">
                  <div className="flex items-center gap-1.5 text-xs text-cyber-muted mb-2"><Shield className="w-3.5 h-3.5" />MITRE ATT&CK</div>
                  {alert.mitre_tactic && <div className="flex gap-2 text-xs"><span className="text-cyber-muted">Tactic:</span><span className="text-cyber-text font-mono">{alert.mitre_tactic}</span></div>}
                  {alert.mitre_technique && <div className="flex gap-2 text-xs mt-1"><span className="text-cyber-muted">Technique:</span><span className="text-cyber-text font-mono">{alert.mitre_technique}</span></div>}
                </div>
              )}
              <AlertAITriage alertId={alertId} />
              <AlertTriageDraft alertId={alertId} />
              <RelatedAlerts alertId={alertId} />
              <div className="border-t border-cyber-border pt-4">
                <h4 className="text-sm font-semibold text-cyber-text mb-3">Quick Actions</h4>
                <div className="space-y-3">
                  <div>
                    <label className="text-xs text-cyber-muted block mb-1">Status</label>
                    <select value={editStatus} onChange={(e) => setEditStatus(e.target.value as AlertStatus)} className="cyber-select w-full">
                      {STATUSES.map((s) => <option key={s} value={s}>{s.replace('_', ' ').replace(/\b\w/g, (c) => c.toUpperCase())}</option>)}
                    </select>
                  </div>
                  <div>
                    <label className="text-xs text-cyber-muted block mb-1">Assign To</label>
                    <input type="text" value={assignTo} onChange={(e) => setAssignTo(e.target.value)} placeholder="analyst@example.com" className="cyber-input w-full" />
                  </div>
                  <div>
                    <label className="text-xs text-cyber-muted block mb-1">Notes</label>
                    <textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={3} placeholder="Add investigation notes..." className="cyber-input w-full resize-none" />
                  </div>
                  {editStatus === 'false_positive' && (
                    <div>
                      <label className="text-xs text-cyber-muted block mb-1">False Positive Reason</label>
                      <input type="text" value={fpReason} onChange={(e) => setFpReason(e.target.value)} placeholder="Why is this a false positive?" className="cyber-input w-full" />
                    </div>
                  )}
                  <div className="flex justify-end items-center gap-2 pt-1">
                    {readOnly && <span className="text-xs text-cyber-muted mr-auto">Read-only demo: changes are disabled.</span>}
                    <button onClick={onClose} className="cyber-btn-secondary">{readOnly ? 'Close' : 'Cancel'}</button>
                    {!readOnly && (
                      <button onClick={handleSave} disabled={mutation.isPending} className="cyber-btn-primary">
                        {mutation.isPending ? 'Saving...' : 'Save Changes'}
                      </button>
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

const AlertTimeline: React.FC = () => {
  const { data = [] } = useQuery({
    queryKey: ['alert-timeline'],
    queryFn: () => getAlertTimeline(24),
    refetchInterval: 60_000,
  });

  if (data.length === 0) return null;

  return (
    <div className="cyber-card p-5 mb-4">
      <h2 className="text-sm font-semibold text-cyber-text flex items-center gap-2 mb-4">
        <TrendingUp className="w-4 h-4 text-cyber-accent" />
        Alert Volume (24h)
      </h2>
      <ResponsiveContainer width="100%" height={140}>
        <BarChart data={data} margin={{ top: 4, right: 4, bottom: 4, left: -20 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#2a3148" />
          <XAxis dataKey="hour" tick={{ fill: '#8892a4', fontSize: 10 }} tickLine={false} axisLine={{ stroke: '#2a3148' }} />
          <YAxis tick={{ fill: '#8892a4', fontSize: 10 }} tickLine={false} axisLine={false} />
          <Tooltip
            contentStyle={{ background: '#1a1f2e', border: '1px solid #2a3148', borderRadius: '6px', color: '#e2e8f0', fontSize: 11 }}
          />
          <Legend wrapperStyle={{ fontSize: 11, color: '#8892a4' }} iconType="circle" iconSize={7} />
          <Bar dataKey="critical" stackId="a" fill={SEVERITY_COLORS.critical} name="Critical" />
          <Bar dataKey="high"     stackId="a" fill={SEVERITY_COLORS.high}     name="High" />
          <Bar dataKey="medium"   stackId="a" fill={SEVERITY_COLORS.medium}   name="Medium" />
          <Bar dataKey="low"      stackId="a" fill={SEVERITY_COLORS.low}      name="Low" radius={[3, 3, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
};

const Alerts: React.FC = () => {
  const [filters, setFilters] = useState<AlertFilters>({ page: 1, page_size: 20 });
  // ?alert=<id> deep links (desktop notifications, copilot, shared links) open that alert
  const [searchParams, setSearchParams] = useSearchParams();
  const [selectedAlertId, setSelectedAlertIdState] = useState<string | null>(searchParams.get('alert'));
  const setSelectedAlertId = (id: string | null) => {
    setSelectedAlertIdState(id);
    const next = new URLSearchParams(searchParams);
    if (id) next.set('alert', id);
    else next.delete('alert');
    setSearchParams(next, { replace: true });
  };
  useEffect(() => {
    const fromUrl = searchParams.get('alert');
    if (fromUrl !== selectedAlertId) setSelectedAlertIdState(fromUrl);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams]);

  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['alerts', filters],
    queryFn: () => getAlerts(filters),
    refetchInterval: 30000,
  });

  const formatTs = (ts: string) => {
    try { return format(parseISO(ts), 'MMM dd, HH:mm'); } catch { return ts; }
  };

  const severityLeftBorder = (severity: string) => {
    switch (severity) {
      case 'critical': return 'border-l-4 border-l-red-500';
      case 'high':     return 'border-l-4 border-l-orange-400';
      case 'medium':   return 'border-l-4 border-l-yellow-400';
      case 'low':      return 'border-l-4 border-l-blue-400';
      default:         return 'border-l-4 border-l-cyber-border';
    }
  };

  return (
    <div>
      <div className="flex items-center justify-between mb-6">
        <div>
          <h1 className="text-2xl font-bold text-cyber-text">Alerts</h1>
          <p className="text-sm text-cyber-muted mt-1">
            {data ? `${data.total.toLocaleString()} alerts` : 'Security alerts management'}
          </p>
        </div>
        <button onClick={() => refetch()} disabled={isFetching} className="flex items-center gap-2 cyber-btn-secondary">
          <RefreshCw className={`w-4 h-4 ${isFetching ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {/* Alert volume timeline chart */}
      <AlertTimeline />

      {/* Filters */}
      <div className="cyber-card p-4 mb-4">
        <div className="flex items-center gap-4 flex-wrap">
          <div>
            <label className="text-[10px] text-cyber-muted uppercase tracking-wider block mb-1">Status</label>
            <select
              value={filters.status || ''}
              onChange={(e) => setFilters((f) => ({ ...f, status: (e.target.value as AlertStatus) || undefined, page: 1 }))}
              className="cyber-select text-sm"
            >
              <option value="">All Statuses</option>
              {STATUSES.map((s) => <option key={s} value={s}>{s.replace('_', ' ').replace(/\b\w/g, (c) => c.toUpperCase())}</option>)}
            </select>
          </div>
          <div>
            <label className="text-[10px] text-cyber-muted uppercase tracking-wider block mb-1">Severity</label>
            <select
              value={filters.severity || ''}
              onChange={(e) => setFilters((f) => ({ ...f, severity: (e.target.value as Severity) || undefined, page: 1 }))}
              className="cyber-select text-sm"
            >
              <option value="">All Severities</option>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</option>)}
            </select>
          </div>
          {(filters.status || filters.severity) && (
            <button onClick={() => setFilters({ page: 1, page_size: 20 })} className="mt-4 text-xs text-cyber-muted hover:text-cyber-text flex items-center gap-1">
              <X className="w-3.5 h-3.5" />Clear
            </button>
          )}
        </div>
      </div>

      {isLoading ? (
        <div className="cyber-card"><TableSkeleton rows={8} cols={5} /></div>
      ) : isError ? (
        <div className="cyber-card p-8 text-center">
          <AlertTriangle className="w-8 h-8 text-cyber-danger mx-auto mb-2" />
          <p className="text-cyber-danger">{(error as Error).message}</p>
        </div>
      ) : data?.items?.length === 0 ? (
        <EmptyState title="No alerts found" description="No alerts match your current filters." icon={<Bell className="w-8 h-8 text-cyber-muted" />} />
      ) : (
        <div className="space-y-3">
          {data?.items.map((alert) => (
            <div
              key={alert.id}
              onClick={() => setSelectedAlertId(alert.id)}
              className={`cyber-card p-4 cursor-pointer hover:border-cyber-border/80 transition-all
                ${severityLeftBorder(alert.severity)}
                ${alert.status === 'resolved' || alert.status === 'false_positive' ? 'opacity-60' : ''}
              `}
            >
              <div className="flex items-start justify-between gap-4">
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 mb-1.5 flex-wrap">
                    <SeverityBadge severity={alert.severity} size="sm" />
                    <StatusBadge status={alert.status} size="sm" />
                    {alert.mitre_tactic && (
                      <span className="text-[10px] px-1.5 py-0.5 bg-purple-900/30 text-purple-400 border border-purple-700/30 rounded font-mono">{alert.mitre_tactic}</span>
                    )}
                    {alert.mitre_technique && (
                      <span className="text-[10px] px-1.5 py-0.5 bg-purple-900/20 text-purple-400/80 border border-purple-700/20 rounded font-mono">{alert.mitre_technique}</span>
                    )}
                  </div>
                  <h3 className="text-sm font-semibold text-cyber-text mb-1">{alert.title}</h3>
                  {alert.description && <p className="text-xs text-cyber-muted line-clamp-1">{alert.description}</p>}
                </div>
                <ChevronDown className="w-4 h-4 text-cyber-muted rotate-[-90deg] flex-shrink-0 mt-0.5" />
              </div>
              <div className="flex items-center gap-4 mt-3 flex-wrap">
                <div className="flex items-center gap-1.5 text-xs text-cyber-muted"><Clock className="w-3 h-3" />{formatTs(alert.created_at)}</div>
                {(alert.source_ips ?? []).length > 0 && (
                  <div className="flex items-center gap-1.5 text-xs text-cyber-muted">
                    <Server className="w-3 h-3" />
                    <span className="font-mono text-cyber-accent">{alert.source_ips[0]}</span>
                    {alert.source_ips.length > 1 && <span className="text-cyber-muted/60">+{alert.source_ips.length - 1}</span>}
                  </div>
                )}
                {(alert.affected_users ?? []).length > 0 && (
                  <div className="flex items-center gap-1.5 text-xs text-cyber-muted">
                    <User className="w-3 h-3" />{alert.affected_users[0]}
                    {alert.affected_users.length > 1 && <span className="text-cyber-muted/60">+{alert.affected_users.length - 1}</span>}
                  </div>
                )}
                {alert.assigned_to && (
                  <div className="flex items-center gap-1.5 text-xs text-cyber-muted">
                    <span>Assigned:</span><span className="text-cyber-text">{alert.assigned_to}</span>
                  </div>
                )}
                {alert.hit_count != null && alert.hit_count > 1 && (
                  <span className="text-[10px] font-bold px-1.5 py-0.5 rounded-full bg-orange-900/40 text-orange-400 border border-orange-700/40">
                    ×{alert.hit_count}
                  </span>
                )}
                {alert.risk_score != null && (
                  <div className="flex items-center gap-1.5 text-xs">
                    <span className="text-cyber-muted">Risk:</span>
                    <div className="w-16 h-1.5 rounded-full bg-cyber-border/40 overflow-hidden">
                      <div
                        className={`h-full rounded-full ${alert.risk_score >= 75 ? 'bg-red-500' : alert.risk_score >= 50 ? 'bg-orange-400' : 'bg-yellow-400'}`}
                        style={{ width: `${Math.min(100, alert.risk_score)}%` }}
                      />
                    </div>
                    <span className="text-cyber-text font-mono">{alert.risk_score.toFixed(0)}</span>
                  </div>
                )}
                <div className="flex items-center gap-1 text-xs text-cyber-muted ml-auto">
                  <Hash className="w-3 h-3" />{alert.event_count} events
                </div>
              </div>
            </div>
          ))}
          {data && (
            <div className="cyber-card overflow-hidden">
              <Pagination page={data.page} pages={data.pages} total={data.total} pageSize={data.page_size} onPageChange={(p) => setFilters((f) => ({ ...f, page: p }))} />
            </div>
          )}
        </div>
      )}

      {selectedAlertId && <AlertDetailPanel alertId={selectedAlertId} onClose={() => setSelectedAlertId(null)} />}
    </div>
  );
};

export default Alerts;
