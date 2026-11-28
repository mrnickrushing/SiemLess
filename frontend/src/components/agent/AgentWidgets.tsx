import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { formatDistanceToNow, parseISO } from 'date-fns';
import { Bot, CheckCircle2, XCircle, FileSearch } from 'lucide-react';
import type { AgentEvidence, AgentTriageReport, TriageVerdict } from '../../types';

export const ago = (ts: string | null | undefined) => {
  if (!ts) return '—';
  try { return formatDistanceToNow(parseISO(ts), { addSuffix: true }); } catch { return ts; }
};

const VERDICT_STYLE: Record<TriageVerdict, string> = {
  true_positive: 'bg-red-900/30 text-red-400 border-red-700/40',
  false_positive: 'bg-emerald-900/30 text-emerald-400 border-emerald-700/40',
  benign: 'bg-sky-900/30 text-sky-400 border-sky-700/40',
  needs_review: 'bg-yellow-900/30 text-yellow-400 border-yellow-700/40',
};

export const VerdictBadge: React.FC<{ verdict: TriageVerdict }> = ({ verdict }) => (
  <span className={`text-[10px] font-semibold px-1.5 py-0.5 rounded border ${VERDICT_STYLE[verdict]}`}>
    {verdict.replace('_', ' ')}
  </span>
);

const evidenceLink = (e: AgentEvidence): string | null => {
  if (e.type === 'event') return `/events/${e.ref}`;
  if (e.type === 'alert') return '/alerts';
  if (e.type === 'rule') return '/rules';
  if (e.type === 'asset') return '/assets';
  return null;
};

export const EvidenceList: React.FC<{ evidence: AgentEvidence[] }> = ({ evidence }) => (
  <ul className="space-y-1">
    {evidence.map((e, i) => {
      const href = evidenceLink(e);
      return (
        <li key={`${e.ref}-${i}`} className="flex items-start gap-2 text-xs">
          <FileSearch className="w-3 h-3 text-cyber-muted mt-0.5 flex-shrink-0" />
          <span className="text-[10px] uppercase font-mono text-cyber-muted w-16 flex-shrink-0">{e.type}</span>
          {href
            ? <Link to={href} className="font-mono text-cyber-accent hover:underline break-all">{e.ref}</Link>
            : <span className="font-mono text-cyber-text break-all">{e.ref}</span>}
          {e.note && <span className="text-cyber-muted">— {e.note}</span>}
        </li>
      );
    })}
  </ul>
);

export const TriageCard: React.FC<{
  report: AgentTriageReport;
  onDecide?: (decision: 'accept' | 'discard', note: string) => void;
  busy?: boolean;
  showAlertLink?: boolean;
}> = ({ report, onDecide, busy, showAlertLink }) => {
  const [note, setNote] = useState('');
  return (
    <div className="border border-cyber-border/60 rounded-lg p-4 space-y-3 bg-cyber-bg/30">
      <div className="flex items-center gap-2 flex-wrap text-xs">
        <Bot className="w-4 h-4 text-cyber-accent" />
        <span className="font-mono text-cyber-text">{report.agent}</span>
        <VerdictBadge verdict={report.verdict} />
        <span className="text-cyber-muted">confidence {Math.round(report.confidence * 100)}%</span>
        <span className="text-cyber-muted ml-auto">{ago(report.created_at)}</span>
      </div>
      {showAlertLink && (
        <div className="text-[11px] text-cyber-muted">Alert <span className="font-mono">{report.alert_id}</span></div>
      )}
      <p className="text-sm text-cyber-text whitespace-pre-wrap">{report.summary}</p>
      {report.evidence.length > 0 && (
        <div>
          <div className="text-[10px] uppercase tracking-wider text-cyber-muted mb-1">Evidence</div>
          <EvidenceList evidence={report.evidence} />
        </div>
      )}
      {report.recommended_actions && report.recommended_actions.length > 0 && (
        <div>
          <div className="text-[10px] uppercase tracking-wider text-cyber-muted mb-1">Recommended</div>
          <ul className="list-disc list-inside text-xs text-cyber-text">{report.recommended_actions.map((a) => <li key={a}>{a}</li>)}</ul>
        </div>
      )}
      {report.status === 'draft' && onDecide ? (
        <div className="flex items-center gap-2 pt-1">
          <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Reviewer note (optional)"
            className="cyber-input flex-1 text-xs" />
          <button disabled={busy} onClick={() => onDecide('discard', note)} className="cyber-btn-secondary text-xs flex items-center gap-1">
            <XCircle className="w-3.5 h-3.5" /> Discard
          </button>
          <button disabled={busy} onClick={() => onDecide('accept', note)} className="cyber-btn-primary text-xs flex items-center gap-1">
            <CheckCircle2 className="w-3.5 h-3.5" /> Accept into notes
          </button>
        </div>
      ) : report.status !== 'draft' && (
        <div className="text-[11px] text-cyber-muted">{report.status} by {report.reviewed_by} {ago(report.reviewed_at)}</div>
      )}
    </div>
  );
};
