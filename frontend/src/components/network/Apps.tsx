import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { decideApp, getApp, getApps, type AppState, type CloudApp } from '../../api/network';
import { useReadOnly } from '../../context/AuthContext';
import { message, when } from './common';

const STATES: Record<AppState, [string, string]> = { new: ['Undecided', 'text-cyber-muted'], approved: ['Allowed', 'text-green-400'], blocked: ['Not allowed', 'text-red-400'] };
// Days are counted in UTC, so today's can already be tomorrow's here.
const day = (iso: string) => (iso === new Date().toISOString().slice(0, 10) ? 'today' : new Date(`${iso}T12:00:00Z`).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }));
const days = (n: number) => (n === 1 ? '1 day' : `${n} days`);
const used = (a: CloudApp) => [a.devices ? (a.devices === 1 ? '1 device' : `${a.devices} devices`) : '', a.installed ? `installed on ${a.installed}` : ''].filter(Boolean).join(', ') || 'not seen lately';

const Setup: React.FC = () => (
  <div className="cyber-card p-5 text-sm text-cyber-text space-y-3 max-w-2xl">
    <h2 className="font-semibold">See which cloud apps are in use</h2>
    <p className="text-cyber-muted">The agent recognizes well-known work apps by the names that are looked up, and reports only which ones. Every other name stays on its machine.</p>
    <p>On a Windows computer, let the agent read the computer&apos;s own lookups (version 1.5.0 or later):</p>
    <pre className="text-xs font-mono bg-cyber-bg border border-cyber-border rounded-sm p-2 overflow-x-auto">{'"computer": {"apps": true}'}</pre>
    <p>Or for the whole network, run it on the machine that answers lookups (Pi-hole, dnsmasq, Unbound, BIND or AdGuard Home), with your networks listed, and name its log:</p>
    <pre className="text-xs font-mono bg-cyber-bg border border-cyber-border rounded-sm p-2 overflow-x-auto">{'"dns_logs": ["/var/log/pihole/pihole.log"]'}</pre>
    <p className="text-cyber-muted">Tell the people on your network before you switch this on. Installed software shows up here by itself.</p>
  </div>
);

const Detail: React.FC<{ id: string }> = ({ id }) => {
  const { data: d, error } = useQuery({ queryKey: ['network', 'app', id], queryFn: () => getApp(id) });
  if (error && !d) return <p className="text-xs text-red-400" role="alert">{message(error)}</p>;
  if (!d) return <p className="text-xs text-cyber-muted">Loading</p>;
  return (
    <div className="space-y-2 text-xs">
      {d.why && <p className="text-yellow-400">{d.why}</p>}
      {d.devices.length > 0 && <div><h3 className="text-cyber-muted">Looked up by, in the last {d.days} days</h3><ul className="mt-1 space-y-0.5">{d.devices.map((x) => <li key={`${x.endpoint_id}${x.ip}`} className="text-cyber-text">{x.label}{x.ip && x.ip !== x.label ? <span className="text-cyber-muted font-mono"> {x.ip}</span> : null}<span className="text-cyber-muted">, on {days(x.days)}, last {day(x.last_day)}</span></li>)}</ul></div>}
      {d.installed.length > 0 && <p className="text-cyber-text"><span className="text-cyber-muted">Installed on </span>{d.installed.map((x) => x.label).join(', ')}</p>}
      <p className="text-cyber-muted">Recognized by {d.domains.slice(0, 6).join(', ')}{d.domains.length > 6 ? ` and ${d.domains.length - 6} more` : ''}.{d.decided_by ? ` ${STATES[d.state][0]}, decided by ${d.decided_by} on ${when(d.decided_at)}.` : ''}</p>
    </div>
  );
};

type Show = 'all' | 'look' | AppState;
export const AppsView: React.FC = () => {
  const qc = useQueryClient(), readOnly = useReadOnly(), [show, setShow] = useState<Show>('all'), [search, setSearch] = useState(''), [open, setOpen] = useState('');
  const { data, error } = useQuery({ queryKey: ['network', 'apps'], queryFn: getApps, refetchInterval: 60000 });
  const decide = useMutation({ mutationFn: (x: { id: string; state: AppState }) => decideApp(x.id, x.state), onSettled: () => { void qc.invalidateQueries({ queryKey: ['network'] }); } });
  if (error && !data) return <div className="cyber-card p-4"><p className="text-sm text-red-400" role="alert">{message(error)}</p></div>;
  if (!data) return <div className="cyber-card p-6 text-sm text-cyber-muted">Loading</div>;
  if (!data.apps.length && !data.watching) return <Setup />;
  const look = (a: CloudApp) => !!a.why && a.state === 'new', q = search.trim().toLowerCase();
  const rows = data.apps.filter((a) => (show === 'all' || (show === 'look' ? look(a) : a.state === show)) && (!q || a.name.toLowerCase().includes(q) || a.kind_name.toLowerCase().includes(q)));
  const n = (f: (a: CloudApp) => boolean) => data.apps.filter(f).length;
  const filters: [Show, string][] = [['all', `All ${data.apps.length}`], ['look', `Worth a look ${n(look)}`], ['new', `Undecided ${n((a) => a.state === 'new')}`], ['approved', `Allowed ${n((a) => a.state === 'approved')}`], ['blocked', `Not allowed ${n((a) => a.state === 'blocked')}`]];
  return (
    <div className="space-y-3 min-w-0">
      <div className="cyber-card min-w-0">
        <div className="p-3 border-b border-cyber-border flex flex-wrap gap-2 items-center">
          <input className="cyber-input flex-1 min-w-48 text-sm" aria-label="Search apps" placeholder="Search apps" value={search} onChange={(e) => setSearch(e.target.value)} />
          <div className="flex flex-wrap gap-1" role="group" aria-label="Show">{filters.map(([v, t]) => <button key={v} type="button" aria-pressed={show === v} onClick={() => setShow(v)} className={`text-xs px-2.5 py-1.5 rounded-sm border ${show === v ? 'border-cyber-accent text-cyber-accent' : 'border-cyber-border text-cyber-muted hover:text-cyber-text'}`}>{t}</button>)}</div>
        </div>
        {decide.error ? <p className="px-3 pt-2 text-sm text-red-400" role="alert">{message(decide.error)}</p> : null}
        <ul className="divide-y divide-cyber-border/50">{rows.map((a) => (
          <li key={a.id} className="px-3 py-2.5">
            <div className="flex flex-wrap gap-x-4 gap-y-2 items-center">
              <div className="min-w-0 flex-1 basis-48">
                {readOnly ? <span className="text-sm text-cyber-text">{a.name}</span> : <button type="button" className="text-sm text-cyber-text hover:text-cyber-accent text-left" aria-expanded={open === a.id} onClick={() => setOpen(open === a.id ? '' : a.id)}>{a.name}</button>}
                <span className="block text-xs text-cyber-muted">{a.kind_name} · {used(a)}</span>
                {look(a) && <span className="block text-xs text-yellow-400">{a.why}</span>}
              </div>
              <span className={`text-xs ${STATES[a.state][1]}`}>{STATES[a.state][0]}</span>
              {!readOnly && <div className="flex gap-1">{(['approved', 'blocked', 'new'] as const).filter((s) => s !== a.state).map((s) => <button key={s} type="button" disabled={decide.isPending} onClick={() => decide.mutate({ id: a.id, state: s })} aria-label={`${s === 'approved' ? 'Allow' : s === 'blocked' ? 'Do not allow' : 'Undo the decision on'} ${a.name}`} className="cyber-btn-secondary text-xs px-2.5 py-1 disabled:opacity-40">{s === 'approved' ? 'Allow' : s === 'blocked' ? 'Do not allow' : 'Undo'}</button>)}</div>}
            </div>
            {open === a.id && <div className="mt-2"><Detail id={a.id} /></div>}
          </li>))}</ul>
        {!rows.length && <p className="p-6 text-sm text-cyber-muted text-center">{data.apps.length ? 'No app matches.' : 'Apps appear here as they are looked up.'}</p>}
      </div>
      <p className="text-[11px] text-cyber-muted max-w-3xl">A lookup does not prove that somebody used an app: a page can load something from it. Marking an app as not allowed raises an alert when it is looked up. The alert does not say by whom. It does not stop anybody. Only the {data.known} apps on the built-in list are recognized.{readOnly ? ' Who looked an app up is shown to analysts.' : ''} Kept for {data.days} days.</p>
    </div>
  );
};
