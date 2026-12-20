import React, { useEffect, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { X } from 'lucide-react';
import { backUpNow, getConfig, type Backup } from '../../api/network';
import { useReadOnly } from '../../context/AuthContext';
import { lines, message, when } from './common';

const TYPES: Record<string, string> = { ios: 'Cisco IOS', nxos: 'Cisco NX-OS', eos: 'Arista EOS', junos: 'Juniper Junos', routeros: 'MikroTik RouterOS', fortios: 'Fortinet FortiOS', openwrt: 'OpenWrt', pfsense: 'pfSense', opnsense: 'OPNsense' };
const MARKS = { '+': ['bg-green-400/10', '+', 'Added'], '-': ['bg-red-400/10', '−', 'Removed'], '=': ['', ' ', ''] } as const;

const Version: React.FC<{ device: string; label: string; version: string; onClose: () => void }> = ({ device, label, version, onClose }) => {
  const box = useRef<HTMLDialogElement>(null), [whole, setWhole] = useState(false);
  useEffect(() => { box.current?.showModal(); }, []);
  const { data: c, error } = useQuery({ queryKey: ['network', 'config', device, version], queryFn: () => getConfig(device, version), retry: false, staleTime: Infinity });
  const full = whole || (c && !c.changes);
  return (
    <dialog ref={box} onClose={onClose} aria-label={`Configuration of ${label}`} className="cyber-card p-0 m-auto! w-[min(64rem,calc(100vw-2rem))] max-h-[85vh] text-cyber-text backdrop:bg-black/70">
      <div className="sticky top-0 bg-cyber-card border-b border-cyber-border p-4 flex flex-wrap gap-2 items-start">
        <div className="min-w-0 flex-1"><h2 className="text-base font-semibold wrap-break-word">{label}</h2>
          {c && <p className="text-xs text-cyber-muted">{when(c.at)}{c.against ? `, compared with ${when(c.against.at)}. Lines: ${lines(c)}.` : '. The first backup, so there is nothing to compare with.'}</p>}</div>
        <button type="button" autoFocus onClick={() => box.current?.close()} aria-label="Close configuration" className="text-cyber-muted hover:text-cyber-text"><X className="w-4 h-4" /></button>
        {c?.changes && <div className="w-full flex gap-1" role="group" aria-label="View">{([[false, 'Changes'], [true, 'Whole configuration']] as const).map(([v, t]) => <button key={t} type="button" aria-pressed={whole === v} onClick={() => setWhole(v)} className={`text-xs px-2.5 py-1.5 rounded-sm border ${whole === v ? 'border-cyber-accent text-cyber-accent' : 'border-cyber-border text-cyber-muted hover:text-cyber-text'}`}>{t}</button>)}</div>}
      </div>
      <div className="p-4 space-y-4">
        {error && <p className="text-sm text-red-400" role="alert">{(error as { response?: { status?: number } }).response?.status === 403 ? 'Reading a configuration takes an analyst account.' : message(error)}</p>}
        {!c && !error && <p className="text-sm text-cyber-muted">Loading</p>}
        {c?.too_different && <p className="text-xs text-cyber-muted">Too much changed to show it line by line.</p>}
        {c && !full && c.changes!.map((h) => (
          <div key={h.line} className="border border-cyber-border rounded-sm overflow-hidden">
            <p className="px-3 py-1 text-[11px] text-cyber-muted bg-cyber-border/30 font-mono break-all">Line {h.line}{h.under ? `, in ${h.under}` : ''}</p>
            <div className="font-mono text-xs">{h.lines.map((l, i) => <div key={i} className={`flex ${MARKS[l.op][0]}`}><span className="w-7 shrink-0 text-center text-cyber-muted select-none" aria-hidden="true">{MARKS[l.op][1]}</span><span className="sr-only">{MARKS[l.op][2]} </span><span className="whitespace-pre-wrap break-all pr-2">{l.text || ' '}</span></div>)}</div>
          </div>))}
        {c && full && <pre className="font-mono text-xs whitespace-pre-wrap break-all">{c.text}</pre>}
        {c && <p className="text-[11px] text-cyber-muted">Passwords and keys were removed by the agent before this was sent. A mark like {'<removed:1a2b3c4d>'} stands for one, and changes when it does. The complete backup is on the agent's machine.</p>}
      </div>
    </dialog>
  );
};

export const ConfigSection: React.FC<{ device: string; label: string; b: Backup; online: boolean }> = ({ device, label, b, online }) => {
  const readOnly = useReadOnly(), qc = useQueryClient(), [all, setAll] = useState(false), [open, setOpen] = useState('');
  const now = useMutation({ mutationFn: () => backUpNow(device), onSettled: () => void qc.invalidateQueries({ queryKey: ['network', 'device', device] }) });
  const shown = all ? b.versions : b.versions.slice(0, 4);
  return (
    <div className="space-y-1.5">
      <h3 className="text-xs text-cyber-muted">Configuration ({TYPES[b.type] ?? b.type})</h3>
      {b.error && <p className={`text-xs ${b.failing ? 'text-red-400' : 'text-yellow-400'}`}>The last backup did not work: {b.error}.</p>}
      <p className="text-xs text-cyber-text">{b.ok_at ? <>Backed up {when(b.ok_at)}{b.stale && <span className="text-yellow-400">, so changes since then are not known</span>}</> : 'Never backed up.'}</p>
      {shown.length > 0 && <ul className="text-xs divide-y divide-cyber-border/50">{shown.map((v) => <li key={v.id} className="flex gap-3 py-1">{readOnly ? <span className="text-cyber-text">{when(v.at)}</span> : <button type="button" className="text-cyber-accent hover:underline" onClick={() => setOpen(v.id)}>{when(v.at)}</button>}<span className="ml-auto text-cyber-muted text-right">{lines(v)}</span></li>)}</ul>}
      {b.versions.length > 4 && <button type="button" className="text-xs text-cyber-accent hover:underline" onClick={() => setAll(!all)}>{all ? 'Show fewer' : `Show all ${b.versions.length} versions`}</button>}
      {!readOnly && <div><button type="button" className="cyber-btn-secondary text-xs px-3 py-1 disabled:opacity-40" disabled={!online || b.waiting || now.isPending} onClick={() => now.mutate()}>{b.waiting ? 'Waiting for the agent' : 'Check now'}</button></div>}
      {now.error ? <p className="text-xs text-red-400" role="alert">{message(now.error)}</p> : null}
      <p className="text-[11px] text-cyber-muted">Checked every hour. A change raises an alert.</p>
      {open && <Version device={device} label={label} version={open} onClose={() => setOpen('')} />}
    </div>
  );
};
