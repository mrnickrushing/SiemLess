import React, { useEffect, useRef } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Sparkles } from 'lucide-react';
import { getEventTriage, triageEvent, type EventTriage } from '../../api/ai';
import { useReadOnly } from '../../context/AuthContext';

const URGENCY = { now: ['Fix now', 'text-red-400'], today: ['Fix today', 'text-orange-400'], soon: ['Fix soon', 'text-yellow-400'], none: ['Nothing to fix', 'text-green-400'] } as const;

const Part: React.FC<{ title: string; children: React.ReactNode }> = ({ title, children }) => (
  <div className="mt-4">
    <h3 className="text-xs font-medium text-cyber-muted uppercase tracking-wider mb-1.5">{title}</h3>
    {children}
  </div>
);

/** What one event is, what to fix and how. The server keeps the answer. `start` asks as soon as the page opens. */
export const EventTriageCard: React.FC<{ eventId: string; start?: boolean }> = ({ eventId, start }) => {
  const readOnly = useReadOnly(), qc = useQueryClient(), key = ['ai', 'event-triage', eventId];
  const { data, error } = useQuery({ queryKey: key, queryFn: () => getEventTriage(eventId), refetchInterval: (q) => (q.state.data?.status === 'running' ? 2500 : false) });
  const ask = useMutation({ mutationFn: (again: boolean) => triageEvent(eventId, again), onSuccess: (d: EventTriage) => qc.setQueryData(key, d) });
  const started = useRef('');
  useEffect(() => {
    if (!start || !data || readOnly || started.current === eventId) return;
    started.current = eventId;
    if (data.available && (data.status === 'none' || data.status === 'failed')) ask.mutate(false);
  }, [start, data, readOnly, eventId, ask]);
  const running = data?.status === 'running' || ask.isPending, r = data?.result;
  const trouble = (ask.error as Error | null)?.message || (data?.status === 'failed' ? data.error : '') || (error as Error | null)?.message;
  return (
    <section className="cyber-card p-6" aria-label="AI triage">
      <div className="flex items-center gap-3">
        <h2 className="text-sm font-semibold text-cyber-text flex items-center gap-1.5"><Sparkles className="w-4 h-4 text-cyber-accent" />AI triage</h2>
        {data && data.available && !readOnly && (
          <button type="button" disabled={running} onClick={() => ask.mutate(!!r)} className={`${r ? 'cyber-btn-secondary' : 'cyber-btn-primary'} text-xs px-3 py-1.5 ml-auto disabled:opacity-40`}>
            {running ? 'Looking at this event' : r ? 'Ask again' : 'Explain and fix'}
          </button>
        )}
      </div>
      {data && !data.available && !r && <p className="text-xs text-cyber-muted mt-2">AI triage is not set up on this server.</p>}
      {data?.available && readOnly && !r && <p className="text-xs text-cyber-muted mt-2">Nobody has asked the AI about this event yet.</p>}
      {running && <p className="text-xs text-cyber-muted mt-2" role="status">This takes about half a minute. You can leave and come back.</p>}
      {trouble && !running && <p className="text-xs text-red-400 mt-2" role="alert">{trouble}</p>}
      {r && !running && (
        <div className="mt-3 text-sm text-cyber-text">
          <div className="flex gap-3 text-xs font-mono"><span className="capitalize text-cyber-muted">{r.verdict}</span><span className={URGENCY[r.urgency][1]}>{URGENCY[r.urgency][0]}</span></div>
          <p className="text-base font-semibold mt-1">{r.headline}</p>
          {r.tampering && <p className="text-xs text-orange-400 mt-2" role="alert">This event, or one around it, contains text that tries to instruct an AI. Be careful with this answer.</p>}
          {r.what_it_is && <Part title="What it is"><p>{r.what_it_is}</p></Part>}
          {r.why_it_matters && <Part title="Why it matters"><p>{r.why_it_matters}</p></Part>}
          {r.what_to_fix.length > 0 && <Part title="What to fix"><ul className="space-y-1.5">{r.what_to_fix.map((f, i) => <li key={i}><span className="font-mono text-cyber-accent break-all">{f.target}</span>: {f.problem}</li>)}</ul></Part>}
          {r.check_first.length > 0 && <Part title="Check first"><ul className="list-disc pl-5 space-y-1">{r.check_first.map((t, i) => <li key={i}>{t}</li>)}</ul></Part>}
          {r.how_to_fix.length > 0 && <Part title="How to fix it"><ol className="list-decimal pl-5 space-y-2.5">{r.how_to_fix.map((s, i) => (
            <li key={i}>{s.step}
              {s.command && <pre className="mt-1 text-xs font-mono bg-cyber-bg border border-cyber-border rounded-sm p-2 whitespace-pre-wrap break-all">{s.command}</pre>}
              {s.caution && <p className="text-xs text-orange-400 mt-1">{s.caution}</p>}
            </li>))}</ol></Part>}
          {r.alerts.length > 0 && <Part title="Alerts with this event"><ul className="space-y-1">{r.alerts.map((x) => <li key={x.id}><Link to={`/alerts?alert=${x.id}`} className="text-cyber-accent hover:underline">{x.title}</Link></li>)}</ul></Part>}
          <p className="text-[11px] text-cyber-muted mt-4">{r.confidence[0].toUpperCase() + r.confidence.slice(1)} confidence. Written by AI from this event{r.nearby_events ? ` and ${r.nearby_events} around it` : ''}. Nothing was changed. Check before you act.</p>
        </div>
      )}
    </section>
  );
};
