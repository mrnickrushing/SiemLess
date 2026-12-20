import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { getFlows, type Amount, type Talker } from '../../api/network';
import { bits, message, volume, when } from './common';
import { Chart } from './Health';

const RANGES = [[1, '1 hour'], [24, '24 hours'], [168, '7 days']] as const;
const total = (x: Amount) => x.in + x.out;

/** Amounts as bars from one baseline, received and sent in one bar with a gap between them. */
const Ranked: React.FC<{ title: string; note?: string; rows: ({ key: string; name: string; sub?: string; onClick?: () => void } & Amount)[] }> = ({ title, note, rows }) => {
  const [all, setAll] = useState(false), top = Math.max(1, ...rows.map(total)), shown = all ? rows : rows.slice(0, 10);
  if (!rows.length) return null;
  return (
    <section className="cyber-card p-4 min-w-0" aria-label={title}>
      <h3 className="text-sm font-semibold text-cyber-text">{title}</h3>
      {note && <p className="text-[11px] text-cyber-muted">{note}</p>}
      <ul className="mt-2 space-y-2">{shown.map((r) => (
        <li key={r.key} className="text-xs" title={`Received ${volume(r.in)}, sent ${volume(r.out)}`}>
          <div className="flex gap-3 items-baseline">
            <span className="min-w-0 truncate">{r.onClick ? <button type="button" onClick={r.onClick} className="text-cyber-text hover:text-cyber-accent">{r.name}</button> : <span className="text-cyber-text">{r.name}</span>}{r.sub && <span className="text-cyber-muted ml-2">{r.sub}</span>}</span>
            <span className="ml-auto text-cyber-text whitespace-nowrap">{volume(total(r))}</span>
          </div>
          <div className="mt-1 flex gap-[2px] h-1.5" aria-hidden="true">
            {r.in > 0 && <span className="rounded-r-sm" style={{ width: `${(r.in / top) * 100}%`, background: '#1fa588' }} />}{r.out > 0 && <span className="rounded-r-sm" style={{ width: `${(r.out / top) * 100}%`, background: '#8a7bff' }} />}
          </div>
          <span className="sr-only">Received {volume(r.in)}, sent {volume(r.out)}</span>
        </li>))}</ul>
      {rows.length > 10 && <button type="button" className="mt-2 text-xs text-cyber-accent hover:underline" onClick={() => setAll(!all)}>{all ? 'Show fewer' : `Show all ${rows.length}`}</button>}
    </section>
  );
};

const Setup: React.FC = () => (
  <div className="p-5 text-sm text-cyber-text space-y-3 max-w-2xl">
    <h2 className="font-semibold">See what the traffic is about</h2>
    <p className="text-cyber-muted">Many routers, firewalls and switches can send summaries of their traffic (NetFlow, IPFIX or sFlow) to the agent. It adds them up by device and service.</p>
    <p>Add this to the agent's config file, with the agent's own address and the router's, then restart the agent (version 1.4.0 or later):</p>
    <pre className="text-xs font-mono bg-cyber-bg border border-cyber-border rounded-sm p-2 overflow-x-auto">{'"flows": {\n  "listen": ["192.168.1.5:2055"],\n  "exporters": ["192.168.1.1"]\n}'}</pre>
    <p>Then switch the export on in the router, to that address and port.</p>
    <p className="text-cyber-muted">Whom your devices talk to is left out unless you add "peers": true. The contents of traffic are never seen.</p>
  </div>
);

export const TrafficView: React.FC<{ probe: string; onOpen: (id: string) => void }> = ({ probe, onOpen }) => {
  const [hours, setHours] = useState(24), [exporter, setExporter] = useState(''), [device, setDevice] = useState('');
  const { data: d, error } = useQuery({ queryKey: ['network', 'flows', probe, hours, exporter, device], queryFn: () => getFlows(probe, hours, exporter, device), refetchInterval: 60000, placeholderData: (old) => old });
  if (error && !d) return <div className="cyber-card p-4"><p className="text-sm text-red-400" role="alert">{message(error)}</p></div>;
  if (!d) return <div className="cyber-card p-6 text-sm text-cyber-muted">Loading</div>;
  if (!d.exporters.length) return <div className="cyber-card"><Setup /></div>;
  const x = d.exporters.find((e) => e.ip === d.exporter)!, now = Date.now();
  // The step that is still going on would look like a drop.
  const series = d.series.filter((r) => d.step_s <= 300 || +new Date(r.at) + d.step_s * 1000 <= now).map((r) => ({ at: r.at, in: (r.in * 8) / d.step_s, out: (r.out * 8) / d.step_s }));
  const talker = (t: Talker, open: boolean) => ({ key: t.ip, name: t.label, sub: t.label === t.ip ? undefined : t.ip, in: t.in, out: t.out, onClick: open ? () => setDevice(t.ip) : undefined });
  const rest = [d.total.internal && `${volume(d.total.internal)} stayed between your devices`, d.total.v6 && `${volume(d.total.v6)} was IPv6, which is not told apart by device`, d.total.other && `${volume(d.total.other)} was between addresses outside your networks`].filter(Boolean);
  return (
    <div className="space-y-3 min-w-0">
      <section className="cyber-card p-4 space-y-3 min-w-0" aria-label="Traffic">
        <div className="flex flex-wrap gap-2 items-center">
          <div className="flex gap-1" role="group" aria-label="Range">{RANGES.map(([h, t]) => <button key={h} type="button" aria-pressed={hours === h} onClick={() => setHours(h)} className={`text-xs px-2.5 py-1.5 rounded-sm border ${hours === h ? 'border-cyber-accent text-cyber-accent' : 'border-cyber-border text-cyber-muted hover:text-cyber-text'}`}>{t}</button>)}</div>
          {d.exporters.length > 1 && <select className="cyber-select text-xs" aria-label="Counted by" value={d.exporter ?? ''} onChange={(e) => setExporter(e.target.value)}>{d.exporters.map((e) => <option key={e.ip} value={e.ip}>{e.label}</option>)}</select>}
        </div>
        <div className="flex flex-wrap gap-x-3 items-baseline">
          <h2 className="text-base font-semibold text-cyber-text wrap-break-word">{d.device ? d.device.label : 'All devices'}</h2>
          {d.device && <><button type="button" className="text-xs text-cyber-accent hover:underline" onClick={() => setDevice('')}>Show all devices</button>{d.device.id && <button type="button" className="text-xs text-cyber-accent hover:underline" onClick={() => onOpen(d.device!.id!)}>Open device</button>}</>}
        </div>
        <p className="text-sm text-cyber-text">Received {volume(d.total.in)}, sent {volume(d.total.out)}<span className="text-cyber-muted"> {d.device ? '' : 'to and from elsewhere '}in the last {RANGES.find(([h]) => h === d.hours)?.[1]}</span></p>
        {series.length > 1 ? <Chart rows={series} keys={['in', 'out']} format={(n) => bits(n)} hours={d.hours} gap={d.step_s * 2500} height={150} label="Traffic received and sent, average of each step" /> : <p className="text-xs text-cyber-muted">The chart starts after two reports, five minutes apart.</p>}
        {!d.device && rest.length > 0 && <p className="text-xs text-cyber-muted">{rest.join('. ')}.</p>}
        {x.silent && <p className="text-xs text-yellow-400">Nothing from {x.label} since {when(x.reported_at)}. What is shown may be out of date.</p>}
        <p className="text-[11px] text-cyber-muted">Counted by {x.label} ({x.format || 'format unknown'}).{x.sampled ? ' It only looks at some packets, so amounts are estimates.' : ''}{x.bad ? ' Part of what it sent could not be read.' : ''} It only counts what passes through it.</p>
      </section>
      <div className="grid gap-3 lg:grid-cols-2 items-start">
        {!d.device && <Ranked title="Devices" note="Choose one to see only its traffic." rows={d.devices.map((t) => talker(t, true))} />}
        <Ranked title="Services" note="By port, so a service on an unusual port may be named wrong." rows={d.apps.map((a) => ({ key: a.name, name: a.name, sub: a.ports.length && !a.name.endsWith(a.ports[0]) ? a.ports.join(', ') : undefined, in: a.in, out: a.out }))} />
        {d.peers.length > 0 && <Ranked title="Talks to" rows={d.peers.map((t) => talker(t, false))} />}
      </div>
      <p className="text-[11px] text-cyber-muted">Traffic between two of your devices counts for both. Kept for 7 days.{x.peers ? '' : ' Whom devices talk to is not recorded.'}</p>
    </div>
  );
};
