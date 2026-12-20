import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { getRemote, openRemote, stopRemote, type RemoteComputer, type RemoteStatus, type RemoteUse } from '../../api/network';
import { message, span, when } from './common';

// Nothing in this page can approve anything, on purpose: its code comes from the server, and the server must not be able to.
const OPEN: RemoteStatus[] = ['waiting', 'sent', 'running'];
const STATUS: Record<RemoteStatus, [string, string]> = { waiting: ['Waiting for the computer', 'text-yellow-400'], sent: ['Passed on', 'text-yellow-400'], running: ['Going on now', 'text-yellow-400'], done: ['Done', 'text-green-400'], failed: ['Failed', 'text-red-400'], refused: ['Refused by the agent', 'text-red-400'], expired: ['Not answered in time', 'text-cyber-muted'], stopped: ['Stopped', 'text-cyber-muted'] };
const DOES = { restart: 'Restart', run: 'Run', reboot: 'Reboot', session: '' };
const title = (u: RemoteUse) => (u.kind === 'session' ? (u.target.startsWith('terminal') ? 'Terminal' : u.target ? `Tunnel to ${u.target.replace(/^tunnel /, '')}` : 'Session') : `${DOES[u.kind]} ${u.target}`.trim());
const Code: React.FC<{ children: string; wrap?: boolean }> = ({ children, wrap }) => <pre className={`text-xs font-mono bg-cyber-bg border border-cyber-border rounded-sm p-2 overflow-x-auto select-all ${wrap ? 'whitespace-pre-wrap break-all' : ''}`}>{children}</pre>;

const Session: React.FC<{ c: RemoteComputer; uses: RemoteUse[]; on: boolean }> = ({ c, uses, on }) => {
  const qc = useQueryClient(), [why, setWhy] = useState('');
  const make = useMutation({ mutationFn: () => openRemote(c.id, why.trim()), onSuccess: () => { setWhy(''); void qc.invalidateQueries({ queryKey: ['network', 'remote'] }); } });
  const use = make.data && uses.find((u) => u.id === make.data.id);
  if (!c.offers.computers.length || !(c.offers.terminal || c.offers.tunnels.length)) return null;
  if (make.data && (!use || use.status === 'waiting')) return (
    <div className="space-y-2 text-xs"><p className="text-cyber-text">Run one of these on the computer that has the key, within {make.data.minutes} minutes. NAME is what you called this machine there.</p>
      {c.offers.terminal && <Code wrap>{`siemless-agent remote terminal NAME ${make.data.code}`}</Code>}
      {c.offers.tunnels.map((t) => <Code wrap key={t}>{`siemless-agent remote tunnel NAME ${make.data.code} ${t}`}</Code>)}</div>);
  return (
    <form className="flex flex-wrap gap-2 items-center" onSubmit={(e) => { e.preventDefault(); make.mutate(); }}>
      <input className="cyber-input text-sm flex-1 min-w-48" aria-label={`Why you need a session on ${c.hostname}`} placeholder="Why" value={why} maxLength={500} disabled={!on} onChange={(e) => setWhy(e.target.value)} />
      <button type="submit" className="cyber-btn-secondary text-sm" disabled={!on || why.trim().length < 3 || make.isPending}>Make a code for a session</button>
      {make.error && <p className="text-xs text-red-400 w-full" role="alert">{message(make.error)}</p>}
    </form>);
};

const Setup: React.FC = () => (
  <details className="cyber-card p-5 text-sm text-cyber-text"><summary className="cursor-pointer font-semibold">Set it up</summary><div className="space-y-3 mt-3 max-w-2xl">
    <p>A computer allows only what its own agent&apos;s config lists (version 1.6.0 or later). Nothing here can change that.</p>
    <Code>{'"remote": {\n  "approvers": [\n    {"name": "phone", "secret": "from: siemless-agent remote new-secret"},\n    {"name": "laptop", "key": "from: siemless-agent remote my-key, on the laptop"}\n  ],\n  "services": ["nginx"],\n  "commands": {"disk-space": ["/usr/bin/df", "-h"]},\n  "terminal": {"user": "ana"},\n  "tunnels": ["192.168.1.1:443"]\n}'}</Code>
    <p className="text-cyber-muted">Leave out what you do not want. Pair the phone in the app, under Network, Computers, Remote control. For terminals and tunnels, on the laptop:</p>
    <Code>{'siemless-agent remote add NAME AGENT-KEY SERVER-ADDRESS'}</Code>
    <p className="text-cyber-muted">AGENT-KEY is what &quot;siemless-agent remote agent-key&quot; prints on the machine itself. Carry it over by hand, so that nobody in between can replace it.</p></div></details>
);

export const RemoteView: React.FC = () => {
  const qc = useQueryClient(), [open, setOpen] = useState('');
  const q = useQuery({ queryKey: ['network', 'remote'], queryFn: getRemote, refetchInterval: (x) => (x.state.data?.uses.some((u) => OPEN.includes(u.status)) ? 4000 : 30000) });
  const stop = useMutation({ mutationFn: stopRemote, onSettled: () => void qc.invalidateQueries({ queryKey: ['network', 'remote'] }) });
  const d = q.data;
  if (!d) return <div className="cyber-card p-6 text-sm text-cyber-muted" role={q.error ? 'alert' : undefined}>{q.error ? message(q.error) : 'Loading'}</div>;
  return (
    <div className="space-y-4 min-w-0">
      {!d.enabled && <p className="cyber-card p-4 text-sm text-yellow-400">Remote control is switched off on this server. Whoever runs it can set REMOTE_CONTROL=true.</p>}
      {d.enabled && !d.may_use && <p className="cyber-card p-4 text-sm text-yellow-400">Using it takes an admin account.</p>}
      <p className="text-sm text-cyber-muted max-w-3xl">Restarts, reboots and commands are approved on your phone. Terminals and tunnels open with the agent&apos;s command line on your own computer. Neither happens on this page: it comes from the server, and a hacked server must not be able to approve anything.</p>
      {d.computers.length > 0 ? <div className="grid gap-3 lg:grid-cols-2 items-start">{d.computers.map((c) => (
        <section key={c.id} className="cyber-card p-4 space-y-3 min-w-0" aria-label={c.hostname ?? 'Computer'}>
          <h2 className="flex gap-3 items-baseline"><span className="text-sm font-semibold text-cyber-text break-all">{c.hostname ?? 'Computer'}</span><span className={`ml-auto text-xs ${c.online ? 'text-green-400' : 'text-cyber-muted'}`}>{c.online ? 'Online' : 'Offline'}</span></h2>
          <dl className="text-xs grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5">{([['Services', c.offers.services.join(', ')], ['Commands', c.offers.commands.join(', ')], ['Reboot', c.offers.reboot ? 'Allowed' : ''], ['Terminal', c.offers.terminal ? 'Allowed' : ''], ['Tunnels to', c.offers.tunnels.join(', ')], ['Phones', c.offers.phones.join(', ')], ['Computers', c.offers.computers.join(', ')]] as const).filter(([, v]) => v).map(([k, v]) => <React.Fragment key={k}><dt className="text-cyber-muted">{k}</dt><dd className="text-cyber-text wrap-break-word min-w-0">{v}</dd></React.Fragment>)}</dl>
          {d.may_use && <Session c={c} uses={d.uses} on={c.online} />}
        </section>))}</div> : <p className="cyber-card p-5 text-sm text-cyber-muted">No computer allows remote control.</p>}
      <Setup />
      {stop.error && <p className="text-sm text-red-400" role="alert">{message(stop.error)}</p>}
      {d.uses.length > 0 && <section className="cyber-card" aria-label="What was done"><h2 className="text-sm font-semibold text-cyber-text px-4 pt-4 pb-2">What was done</h2><ul>{d.uses.map((u) => (
        <li key={u.id} className="border-t border-cyber-border/50 px-4 py-3 text-xs">
          <div className="flex flex-wrap gap-x-4 gap-y-1 items-baseline"><button type="button" aria-expanded={open === u.id} onClick={() => setOpen(open === u.id ? '' : u.id)} className="text-sm text-left text-cyber-text hover:text-cyber-accent wrap-break-word">{title(u)}<span className="text-cyber-muted"> on {u.host || 'a removed computer'}</span></button>
            <span className={`sm:ml-auto ${STATUS[u.status][1]}`}>{STATUS[u.status][0]}{u.status === 'stopped' && u.stopped_by ? ` by ${u.stopped_by}` : ''}</span><span className="text-cyber-muted">{when(u.created_at)}</span>
            {OPEN.includes(u.status) && (u.kind === 'session' || u.status === 'sent') && <button type="button" className="text-red-400 hover:underline" disabled={stop.isPending} onClick={() => stop.mutate(u.id)}>{u.kind === 'session' ? 'Stop' : 'Take back'}</button>}</div>
          {open === u.id && <div className="mt-2 space-y-2">
            <p className="text-cyber-muted wrap-break-word">{[`Asked for by ${u.requested_by}`, u.approver && `approved by ${u.approver}`, u.began_at && u.ended_at && `lasted ${span((+new Date(u.ended_at) - +new Date(u.began_at)) / 1000)}`, u.kind === 'session' && u.transferred_kb > 0 && `${u.transferred_kb} kB passed on, encrypted`].filter(Boolean).join(', ')}. Reason: {u.reason}</p>
            {u.output.trim() && <pre className="font-mono bg-cyber-bg border border-cyber-border rounded-sm p-2 overflow-x-auto max-h-80 whitespace-pre-wrap wrap-break-word">{u.output.trim()}</pre>}</div>}
        </li>))}</ul></section>}
    </div>
  );
};
