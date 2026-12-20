import React, { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle, CheckCircle, ChevronDown, ChevronRight, Clock, Hand, PauseCircle,
  RefreshCw, ShieldCheck, XCircle, Zap,
} from 'lucide-react';
import {
  decideApproval, listApprovals, listSoarPlaybooks, listSoarRuns, setPlaybookEnabled, setPlaybookMode,
  type SoarApproval, type SoarPlaybook, type SoarRun,
} from '../api/playbooks';
import { useReadOnly } from '../context/AuthContext';

// NIST SP 800-61 incident-handling phases, in order.
const PHASES: [string, string][] = [
  ['detection_analysis', 'Detection & Analysis'],
  ['containment', 'Containment'],
  ['eradication', 'Eradication'],
  ['recovery', 'Recovery'],
  ['post_incident', 'Post-Incident'],
  ['preparation', 'Preparation'],
];
const PHASE_LABEL = Object.fromEntries(PHASES);

const STATUS_STYLE: Record<string, string> = {
  ok: 'bg-green-400/10 text-green-400',
  completed: 'bg-green-400/10 text-green-400',
  approved: 'bg-green-400/10 text-green-400',
  planned: 'bg-sky-400/10 text-sky-400',
  dry_run: 'bg-sky-400/10 text-sky-400',
  live: 'bg-red-500/15 text-red-400',
  skipped: 'bg-cyber-border/30 text-cyber-muted',
  running: 'bg-yellow-400/10 text-yellow-400',
  waiting_approval: 'bg-amber-400/10 text-amber-400',
  pending: 'bg-amber-400/10 text-amber-400',
};

function Badge({ status }: { status: string }) {
  return (
    <span className={`text-[11px] px-1.5 py-0.5 rounded-sm font-medium ${STATUS_STYLE[status] ?? 'bg-red-400/10 text-red-400'}`}>
      {status.replace('_', ' ')}
    </span>
  );
}

function when(iso: string | null) {
  return iso ? new Date(iso).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—';
}

function primaryPhase(pb: SoarPlaybook) {
  // a playbook is filed under the first response phase it acts in (containment beats analysis)
  for (const p of ['containment', 'eradication', 'recovery']) if (pb.phases.includes(p)) return p;
  return pb.phases[0] ?? 'detection_analysis';
}

const ApprovalsPanel: React.FC<{ readOnly: boolean }> = ({ readOnly }) => {
  const qc = useQueryClient();
  const { data = [] } = useQuery({ queryKey: ['soar-approvals'], queryFn: listApprovals, refetchInterval: 10_000 });
  const decide = useMutation({
    mutationFn: ({ a, d }: { a: SoarApproval; d: 'approve' | 'reject' }) => decideApproval(a.id, d),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['soar-approvals'] });
      qc.invalidateQueries({ queryKey: ['soar-playbooks'] });
      qc.invalidateQueries({ queryKey: ['soar-runs'] });
    },
  });
  if (!data.length) return null;
  return (
    <div className="cyber-card border border-amber-400/40">
      <div className="px-5 py-3 border-b border-cyber-border/30 flex items-center gap-2">
        <Hand className="w-4 h-4 text-amber-400" />
        <h2 className="text-sm font-semibold text-cyber-text">Pending approvals ({data.length})</h2>
        <span className="text-xs text-cyber-muted ml-2">Runs are paused here until an analyst decides. Expired requests follow the step's on_timeout policy.</span>
      </div>
      <div className="divide-y divide-cyber-border/30">
        {data.map((a) => (
          <div key={a.id} className="px-5 py-3 space-y-2">
            <div className="flex items-center gap-3">
              <PauseCircle className="w-4 h-4 text-amber-400 shrink-0" />
              <div className="flex-1 min-w-0">
                <p className="text-sm text-cyber-text">{a.title}</p>
                <p className="text-xs text-cyber-muted">
                  {a.playbook_name} · step <code>{a.step_id}</code> · <Badge status={a.mode} /> · expires {when(a.expires_at)}
                </p>
              </div>
              {!readOnly && (
                <div className="flex gap-2">
                  <button className="cyber-btn-primary text-xs px-3 py-1.5" disabled={decide.isPending}
                          onClick={() => decide.mutate({ a, d: 'approve' })}>Approve</button>
                  <button className="cyber-btn-secondary text-xs px-3 py-1.5" disabled={decide.isPending}
                          onClick={() => decide.mutate({ a, d: 'reject' })}>Reject</button>
                </div>
              )}
            </div>
            {a.summary && <p className="text-xs text-cyber-muted whitespace-pre-wrap">{a.summary}</p>}
            {a.plan?.length > 0 && (
              <details className="text-xs">
                <summary className="cursor-pointer text-cyber-muted">What approval will do ({a.plan.length} action{a.plan.length !== 1 ? 's' : ''})</summary>
                <pre className="mt-2 p-2 bg-cyber-bg/60 rounded-sm overflow-x-auto text-[11px] text-cyber-text">{JSON.stringify(a.plan, null, 2)}</pre>
              </details>
            )}
          </div>
        ))}
      </div>
      {decide.isError && <p className="px-5 pb-3 text-xs text-red-400">Decision failed: {(decide.error as Error).message}</p>}
    </div>
  );
};

const RunRow: React.FC<{ run: SoarRun }> = ({ run }) => {
  const [open, setOpen] = useState(false);
  return (
    <div className="text-xs">
      <button className="w-full flex items-center gap-3 py-1.5 text-left" onClick={() => setOpen(!open)}>
        {open ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
        <span className="text-cyber-muted w-28">{when(run.started_at)}</span>
        <Badge status={run.status} />
        <span className="text-cyber-muted">{run.mode}</span>
        <span className="text-cyber-muted">{run.steps_done}/{run.steps_total} steps</span>
        <span className="text-cyber-muted truncate">by {run.triggered_by ?? 'system'}</span>
        {run.error && <span className="text-red-400 truncate max-w-[280px]">{run.error}</span>}
      </button>
      {open && (
        <table className="ml-6 mb-2 w-[calc(100%-1.5rem)]">
          <tbody>
            {(run.step_results ?? []).map((s, i) => (
              <tr key={`${s.id}-${i}`} className="border-t border-cyber-border/20">
                <td className="py-1 pr-3 font-mono text-cyber-text">{s.id}</td>
                <td className="py-1 pr-3 text-cyber-muted">{s.action}</td>
                <td className="py-1 pr-3"><Badge status={s.status} /></td>
                <td className="py-1 pr-3 text-cyber-muted">{s.attempts && s.attempts > 1 ? `${s.attempts} attempts` : ''}</td>
                <td className="py-1 text-red-400 truncate max-w-[320px]">{s.error ?? ''}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
};

const PlaybookDetail: React.FC<{ pb: SoarPlaybook }> = ({ pb }) => {
  const { data: runs = [], isLoading } = useQuery({
    queryKey: ['soar-runs', pb.id], queryFn: () => listSoarRuns(pb.id), refetchInterval: 15_000,
  });
  return (
    <div className="px-5 pb-4 bg-cyber-bg/40 border-t border-cyber-border/30 grid lg:grid-cols-2 gap-6">
      <div>
        <p className="text-xs font-medium text-cyber-muted uppercase tracking-wider py-3">Steps</p>
        <ol className="space-y-1">
          {pb.steps.map((s, i) => {
            const gate = s.action === 'approval';
            return (
              <li key={s.id ?? i}
                  className={`flex items-start gap-2 text-xs px-2 py-1.5 rounded-sm ${gate ? 'bg-amber-400/10 border border-amber-400/40' : ''}`}>
                <span className="text-cyber-muted w-5 text-right">{i + 1}.</span>
                {gate ? <Hand className="w-3.5 h-3.5 text-amber-400 mt-0.5" /> : <Zap className="w-3.5 h-3.5 text-cyber-accent mt-0.5" />}
                <div className="min-w-0">
                  <span className="font-mono text-cyber-text">{s.id}</span>{' '}
                  <span className={gate ? 'text-amber-400 font-medium' : 'text-cyber-muted'}>{gate ? 'HUMAN APPROVAL' : s.action}</span>
                  {s.phase && <span className="ml-2 text-cyber-muted/70">[{PHASE_LABEL[s.phase] ?? s.phase}]</span>}
                  {s.if && <div className="text-cyber-muted/70 font-mono truncate">if {s.if}</div>}
                  {s.foreach && <div className="text-cyber-muted/70 font-mono truncate">foreach {s.foreach}</div>}
                  {s.on_failure && s.on_failure !== 'stop' && <div className="text-cyber-muted/70">on_failure: {s.on_failure}</div>}
                </div>
              </li>
            );
          })}
        </ol>
      </div>
      <div>
        <p className="text-xs font-medium text-cyber-muted uppercase tracking-wider py-3">Run history</p>
        {isLoading && <RefreshCw className="w-4 h-4 animate-spin text-cyber-muted" />}
        {!isLoading && !runs.length && <p className="text-xs text-cyber-muted italic">No runs yet.</p>}
        {runs.map((r) => <RunRow key={r.id} run={r} />)}
      </div>
    </div>
  );
};

const Playbooks: React.FC = () => {
  const readOnly = useReadOnly();
  const qc = useQueryClient();
  const [expanded, setExpanded] = useState<string | null>(null);
  const { data = [], isLoading, refetch } = useQuery({ queryKey: ['soar-playbooks'], queryFn: listSoarPlaybooks, refetchInterval: 15_000 });
  const refresh = () => qc.invalidateQueries({ queryKey: ['soar-playbooks'] });
  const mode = useMutation({ mutationFn: (pb: SoarPlaybook) => setPlaybookMode(pb.id, pb.mode === 'live' ? 'dry_run' : 'live'), onSuccess: refresh });
  const enable = useMutation({ mutationFn: (pb: SoarPlaybook) => setPlaybookEnabled(pb.id, !pb.enabled), onSuccess: refresh });

  const grouped = useMemo(() => {
    const g: Record<string, SoarPlaybook[]> = {};
    for (const pb of data) (g[primaryPhase(pb)] ??= []).push(pb);
    return g;
  }, [data]);
  const live = data.filter((p) => p.mode === 'live').length;
  const gates = data.reduce((n, p) => n + p.approval_steps, 0);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-cyber-text flex items-center gap-2"><ShieldCheck className="w-5 h-5 text-cyber-accent" /> Response Playbooks</h1>
          <p className="text-sm text-cyber-muted mt-1">
            {data.length} playbooks-as-code · {live} live · {data.length - live} dry-run · {gates} human approval gates.
            New and edited playbooks start in dry-run: they plan every action and change nothing until an admin switches them live.
          </p>
        </div>
        <button onClick={() => refetch()} className="cyber-btn-secondary text-xs px-3 py-1.5 flex items-center gap-1">
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      <ApprovalsPanel readOnly={readOnly} />

      {isLoading && <RefreshCw className="w-5 h-5 animate-spin text-cyber-muted" />}
      {(mode.isError || enable.isError) && (
        <p className="text-xs text-red-400 flex items-center gap-1"><AlertTriangle className="w-3.5 h-3.5" />
          {((mode.error || enable.error) as Error)?.message} {mode.isError ? '(switching modes requires an admin)' : ''}
        </p>
      )}

      {PHASES.filter(([p]) => grouped[p]?.length).map(([phase, label]) => (
        <div key={phase} className="cyber-card">
          <div className="px-5 py-3 border-b border-cyber-border/30">
            <h2 className="text-sm font-semibold text-cyber-text">{label} <span className="text-cyber-muted font-normal">({grouped[phase].length})</span></h2>
          </div>
          <div className="divide-y divide-cyber-border/30">
            {grouped[phase].map((pb) => {
              const open = expanded === pb.id;
              const t = pb.trigger_config ?? {};
              return (
                <div key={pb.id}>
                  <div className="px-5 py-3 flex items-center gap-4">
                    <button onClick={() => setExpanded(open ? null : pb.id)} className="text-cyber-muted">
                      {open ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                    </button>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <p className="text-sm font-medium text-cyber-text">{pb.name}</p>
                        <span className={`text-[11px] px-1.5 py-0.5 rounded-sm font-semibold ${pb.mode === 'live' ? 'bg-red-500/15 text-red-400' : 'bg-sky-400/10 text-sky-400'}`}>
                          {pb.mode === 'live' ? 'LIVE' : 'DRY RUN'}
                        </span>
                        {!pb.enabled && <span className="text-[11px] px-1.5 py-0.5 rounded-sm bg-cyber-border/30 text-cyber-muted">disabled</span>}
                        {pb.attack.map((t) => (
                          <span key={t} className="text-[11px] px-1.5 py-0.5 rounded-sm bg-purple-400/10 text-purple-300 font-mono">{t}</span>
                        ))}
                        {pb.pending_approvals > 0 && <span className="text-[11px] px-1.5 py-0.5 rounded-sm bg-amber-400/15 text-amber-400">{pb.pending_approvals} awaiting approval</span>}
                      </div>
                      {pb.description && <p className="text-xs text-cyber-muted mt-1 line-clamp-2">{pb.description}</p>}
                      <div className="flex items-center gap-4 mt-1 text-xs text-cyber-muted flex-wrap">
                        <span>Triggers: {t.rules?.length ? t.rules.map((r) => <code key={r} className="mr-1">{r}</code>) : t.min_severity ? `severity ≥ ${t.min_severity}` : t.severity ? `severity = ${t.severity}` : 'manual'}</span>
                        <span>{pb.steps.length} steps · {pb.approval_steps} approval gate{pb.approval_steps !== 1 ? 's' : ''}</span>
                        <span>{pb.run_count} runs</span>
                        {pb.last_run_status && <span className="flex items-center gap-1">last <Badge status={pb.last_run_status} /></span>}
                        {pb.last_triggered_at && <span className="flex items-center gap-1"><Clock className="w-3 h-3" />{when(pb.last_triggered_at)}</span>}
                      </div>
                    </div>
                    {!readOnly && (
                      <div className="flex items-center gap-2">
                        <button onClick={() => enable.mutate(pb)} className="cyber-btn-secondary text-xs px-2.5 py-1.5 flex items-center gap-1"
                                title={pb.enabled ? 'Disable automatic triggering' : 'Enable automatic triggering'}>
                          {pb.enabled ? <CheckCircle className="w-3.5 h-3.5 text-green-400" /> : <XCircle className="w-3.5 h-3.5" />}
                          {pb.enabled ? 'Enabled' : 'Disabled'}
                        </button>
                        <button onClick={() => {
                                  if (pb.mode === 'live' || window.confirm(`Switch "${pb.name}" to LIVE? Approved steps will call real APIs.`)) mode.mutate(pb);
                                }}
                                className="cyber-btn-secondary text-xs px-2.5 py-1.5" title="Admin only">
                          {pb.mode === 'live' ? 'Switch to dry-run' : 'Go live'}
                        </button>
                      </div>
                    )}
                  </div>
                  {open && <PlaybookDetail pb={pb} />}
                </div>
              );
            })}
          </div>
        </div>
      ))}
      {!isLoading && !data.length && (
        <div className="text-center py-12">
          <Zap className="w-10 h-10 text-cyber-muted/30 mx-auto mb-3" />
          <p className="text-sm text-cyber-muted">No playbooks loaded. The library in backend/playbooks/ syncs on startup.</p>
        </div>
      )}
    </div>
  );
};

export default Playbooks;
