import React, { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { format, parseISO } from 'date-fns';
import { Bot, ShieldAlert, CheckCircle2, XCircle, Clock, History, ScrollText, Ban, UserX, ServerOff, KeyRound } from 'lucide-react';
import toast from 'react-hot-toast';
import { decideAgentAction, decideTriage, getAgentActions, getAgentAudit, getTriageReports } from '../api/agent';
import { EvidenceList, TriageCard, ago } from '../components/agent/AgentWidgets';
import { LoadingSpinner } from '../components/shared/LoadingSpinner';
import EmptyState from '../components/shared/EmptyState';
import type { AgentAction } from '../types';
import { useReadOnly } from '../context/AuthContext';

const POLL = 15_000;

const ACTION_META: Record<AgentAction['action'], { label: string; icon: React.ReactNode }> = {
  block_ip: { label: 'Block IP', icon: <Ban className="w-4 h-4" /> },
  disable_user: { label: 'Disable user', icon: <UserX className="w-4 h-4" /> },
  isolate_host: { label: 'Isolate host', icon: <ServerOff className="w-4 h-4" /> },
  revoke_sessions: { label: 'Revoke sessions', icon: <KeyRound className="w-4 h-4" /> },
};

const STATUS_STYLE: Record<string, string> = {
  pending_approval: 'bg-yellow-900/30 text-yellow-400 border-yellow-700/40',
  executed: 'bg-emerald-900/30 text-emerald-400 border-emerald-700/40',
  approved: 'bg-emerald-900/30 text-emerald-400 border-emerald-700/40',
  rejected: 'bg-cyber-border/40 text-cyber-muted border-cyber-border',
  expired: 'bg-cyber-border/40 text-cyber-muted border-cyber-border',
  failed: 'bg-red-900/30 text-red-400 border-red-700/40',
};

const Countdown: React.FC<{ until: string | null }> = ({ until }) => {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);
  if (!until) return null;
  const ms = parseISO(until).getTime() - now;
  if (ms <= 0) return <span className="text-cyber-muted">expired</span>;
  const m = Math.floor(ms / 60000);
  const h = Math.floor(m / 60);
  return <span className={m < 30 ? 'text-orange-400' : 'text-cyber-muted'}>expires in {h ? `${h}h ` : ''}{m % 60}m</span>;
};

const DecisionModal: React.FC<{
  action: AgentAction;
  decision: 'approve' | 'reject';
  busy: boolean;
  onConfirm: (note: string) => void;
  onCancel: () => void;
}> = ({ action, decision, busy, onConfirm, onCancel }) => {
  const [note, setNote] = useState('');
  const approve = decision === 'approve';
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center">
      <div className="absolute inset-0 bg-black/60 backdrop-blur-xs" onClick={onCancel} />
      <div className="relative bg-cyber-card border border-cyber-border rounded-xl shadow-2xl p-6 max-w-md w-full mx-4 animate-fade-in">
        <h3 className="text-lg font-semibold text-cyber-text mb-1">
          {approve ? 'Approve' : 'Reject'} {ACTION_META[action.action].label.toLowerCase()}?
        </h3>
        <p className="text-sm text-cyber-muted mb-3">
          Target <span className="font-mono text-cyber-text">{action.target}</span>, proposed by {action.requested_by}.
          {approve && ' Approving adds the target to the containment watchlist and calls the configured containment webhook.'}
        </p>
        <textarea value={note} onChange={(e) => setNote(e.target.value)} rows={3}
          placeholder={approve ? 'How did you verify this? (recorded in the audit trail)' : 'Why is this rejected?'}
          className="cyber-input w-full text-sm resize-none" />
        <div className="flex justify-end gap-3 mt-4">
          <button onClick={onCancel} className="cyber-btn-secondary">Cancel</button>
          <button disabled={busy} onClick={() => onConfirm(note)} className={approve ? 'cyber-btn-danger' : 'cyber-btn-primary'}>
            {busy ? 'Working…' : approve ? 'Approve and execute' : 'Reject'}
          </button>
        </div>
      </div>
    </div>
  );
};

const ActionCard: React.FC<{ a: AgentAction; onDecide?: (d: 'approve' | 'reject') => void }> = ({ a, onDecide }) => (
  <div className={`cyber-card p-4 space-y-3 ${a.status === 'pending_approval' ? 'border-yellow-700/50' : ''}`}>
    <div className="flex items-center gap-2 flex-wrap">
      <span className="text-cyber-accent">{ACTION_META[a.action]?.icon}</span>
      <span className="text-sm font-semibold text-cyber-text">{ACTION_META[a.action]?.label ?? a.action}</span>
      <span className="font-mono text-sm text-cyber-text bg-cyber-bg/60 px-2 py-0.5 rounded-sm">{a.target}</span>
      <span className={`text-[10px] px-1.5 py-0.5 rounded-sm border ${STATUS_STYLE[a.status] ?? ''}`}>{a.status.replace('_', ' ')}</span>
      <span className="ml-auto text-xs text-cyber-muted flex items-center gap-1">
        <Clock className="w-3 h-3" />{ago(a.created_at)}
        {a.status === 'pending_approval' && <> · <Countdown until={a.expires_at} /></>}
      </span>
    </div>
    <p className="text-sm text-cyber-text whitespace-pre-wrap">{a.justification}</p>
    <div>
      <div className="text-[10px] uppercase tracking-wider text-cyber-muted mb-1">Evidence</div>
      <EvidenceList evidence={a.evidence} />
    </div>
    <div className="flex items-center gap-2 text-xs text-cyber-muted">
      <Bot className="w-3.5 h-3.5" /> {a.requested_by}
      {a.alert_id && <> · alert <span className="font-mono">{a.alert_id.slice(0, 8)}</span></>}
      {a.decided_by && <> · {a.status} by {a.decided_by} {ago(a.decided_at)}</>}
    </div>
    {a.decision_note && <p className="text-xs text-cyber-muted italic">“{a.decision_note}”</p>}
    {a.result && a.status !== 'pending_approval' && (
      <pre className="text-[11px] font-mono bg-cyber-bg/60 rounded-sm p-2 overflow-x-auto text-cyber-muted">{JSON.stringify(a.result)}</pre>
    )}
    {onDecide && a.status === 'pending_approval' && (
      <div className="flex justify-end gap-2">
        <button onClick={() => onDecide('reject')} className="cyber-btn-secondary text-xs flex items-center gap-1">
          <XCircle className="w-3.5 h-3.5" /> Reject
        </button>
        <button onClick={() => onDecide('approve')} className="cyber-btn-danger text-xs flex items-center gap-1">
          <CheckCircle2 className="w-3.5 h-3.5" /> Approve
        </button>
      </div>
    )}
  </div>
);

const AgentActivity: React.FC = () => {
  const qc = useQueryClient();
  const readOnly = useReadOnly();
  const [pendingDecision, setPendingDecision] = useState<{ action: AgentAction; decision: 'approve' | 'reject' } | null>(null);
  const [deniedOnly, setDeniedOnly] = useState(false);

  const pending = useQuery({ queryKey: ['agent-actions', 'pending'], queryFn: () => getAgentActions('pending_approval'), refetchInterval: POLL });
  const history = useQuery({ queryKey: ['agent-actions', 'all'], queryFn: () => getAgentActions(undefined, 50), refetchInterval: POLL });
  const drafts = useQuery({ queryKey: ['agent-triage', 'draft'], queryFn: () => getTriageReports({ status: 'draft' }), refetchInterval: POLL });
  const audit = useQuery({ queryKey: ['agent-audit', deniedOnly], queryFn: () => getAgentAudit(200, deniedOnly), refetchInterval: POLL });

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ['agent-actions'] });
    qc.invalidateQueries({ queryKey: ['agent-triage'] });
    qc.invalidateQueries({ queryKey: ['agent-audit'] });
  };

  const decideAction = useMutation({
    mutationFn: ({ id, decision, note }: { id: string; decision: 'approve' | 'reject'; note: string }) => decideAgentAction(id, decision, note),
    onSuccess: (a) => {
      toast[a.status === 'failed' ? 'error' : 'success'](`Action ${a.status}`);
      setPendingDecision(null);
      invalidate();
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const decideDraft = useMutation({
    mutationFn: ({ id, decision, note }: { id: string; decision: 'accept' | 'discard'; note: string }) => decideTriage(id, decision, note),
    onSuccess: (r) => { toast.success(`Triage ${r.status}`); invalidate(); qc.invalidateQueries({ queryKey: ['alert', r.alert_id] }); },
    onError: (e: Error) => toast.error(e.message),
  });

  const decided = (history.data ?? []).filter((a) => a.status !== 'pending_approval');

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-bold text-cyber-text flex items-center gap-2">
          <Bot className="w-6 h-6 text-cyber-accent" /> Agent Activity
        </h1>
        <p className="text-sm text-cyber-muted mt-1">
          The AI triage agent can read and propose. Containment runs only after an analyst approves it here, and every agent
          request is in the audit log below.
        </p>
      </div>

      <section>
        <h2 className="text-sm font-semibold text-cyber-text uppercase tracking-wider mb-3 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-yellow-400" /> Awaiting approval
          {!!pending.data?.length && <span className="text-[10px] px-1.5 py-0.5 rounded-full bg-yellow-600 text-white">{pending.data.length}</span>}
        </h2>
        {pending.isLoading ? <LoadingSpinner /> : pending.data?.length ? (
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
            {pending.data.map((a) => (
              <ActionCard key={a.id} a={a} onDecide={readOnly ? undefined : (decision) => setPendingDecision({ action: a, decision })} />
            ))}
          </div>
        ) : (
          <div className="cyber-card"><EmptyState title="Nothing to approve" description="Containment proposed by the agent will appear here." icon={<ShieldAlert className="w-8 h-8 text-cyber-muted" />} /></div>
        )}
      </section>

      <section>
        <h2 className="text-sm font-semibold text-cyber-text uppercase tracking-wider mb-3 flex items-center gap-2">
          <ScrollText className="w-4 h-4 text-cyber-accent" /> Triage drafts
        </h2>
        {drafts.isLoading ? <LoadingSpinner /> : drafts.data?.length ? (
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
            {drafts.data.map((r) => (
              <TriageCard key={r.id} report={r} showAlertLink busy={decideDraft.isPending}
                onDecide={readOnly ? undefined : (decision, note) => decideDraft.mutate({ id: r.id, decision, note })} />
            ))}
          </div>
        ) : <p className="text-sm text-cyber-muted">No drafts waiting for review.</p>}
      </section>

      <section>
        <h2 className="text-sm font-semibold text-cyber-text uppercase tracking-wider mb-3 flex items-center gap-2">
          <History className="w-4 h-4 text-cyber-muted" /> Decided actions
        </h2>
        {decided.length ? (
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">{decided.slice(0, 20).map((a) => <ActionCard key={a.id} a={a} />)}</div>
        ) : <p className="text-sm text-cyber-muted">No decisions yet.</p>}
      </section>

      <section>
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-semibold text-cyber-text uppercase tracking-wider">Audit log</h2>
          <label className="flex items-center gap-2 text-xs text-cyber-muted">
            <input type="checkbox" checked={deniedOnly} onChange={(e) => setDeniedOnly(e.target.checked)} className="accent-emerald-500" />
            Denied only
          </label>
        </div>
        <div className="cyber-card overflow-x-auto">
          {audit.isError ? (
            <p className="p-4 text-sm text-cyber-danger">{(audit.error as Error).message}</p>
          ) : (
            <table className="w-full min-w-[800px] text-xs">
              <thead>
                <tr className="border-b border-cyber-border bg-cyber-bg/30 text-left text-cyber-muted uppercase tracking-wider">
                  <th className="px-3 py-2">Time</th><th className="px-3 py-2">Agent</th><th className="px-3 py-2">Tool</th>
                  <th className="px-3 py-2">Request</th><th className="px-3 py-2 text-right">Status</th><th className="px-3 py-2 text-right">ms</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cyber-border/30">
                {(audit.data ?? []).map((r) => (
                  <tr key={r.id} className={r.allowed ? '' : 'bg-red-900/15'}>
                    <td className="px-3 py-1.5 font-mono text-cyber-muted whitespace-nowrap">
                      {r.created_at ? format(parseISO(r.created_at), 'MMM dd HH:mm:ss') : '—'}
                    </td>
                    <td className="px-3 py-1.5 font-mono text-cyber-text">{r.agent}</td>
                    <td className="px-3 py-1.5 font-mono text-cyber-muted">{r.tool ?? '—'}</td>
                    <td className="px-3 py-1.5 font-mono text-cyber-text break-all">
                      <span className="text-cyber-accent">{r.method}</span> {r.path}{r.query ? `?${r.query}` : ''}
                    </td>
                    <td className="px-3 py-1.5 text-right">
                      <span className={`font-mono ${r.allowed ? (r.status_code >= 400 ? 'text-yellow-400' : 'text-emerald-400') : 'text-red-400 font-semibold'}`}>
                        {r.status_code}{!r.allowed && ' denied'}
                      </span>
                    </td>
                    <td className="px-3 py-1.5 text-right font-mono text-cyber-muted">{r.duration_ms ?? '—'}</td>
                  </tr>
                ))}
                {!audit.isLoading && !audit.data?.length && (
                  <tr><td colSpan={6} className="text-center py-6 text-cyber-muted">No agent requests recorded.</td></tr>
                )}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {pendingDecision && (
        <DecisionModal
          action={pendingDecision.action}
          decision={pendingDecision.decision}
          busy={decideAction.isPending}
          onCancel={() => setPendingDecision(null)}
          onConfirm={(note) => decideAction.mutate({ id: pendingDecision.action.id, decision: pendingDecision.decision, note })}
        />
      )}
    </div>
  );
};

export default AgentActivity;
