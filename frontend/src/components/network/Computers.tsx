import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { getComputer, getComputers, type Computer, type ComputerDetail } from '../../api/network';
import { useReadOnly } from '../../context/AuthContext';
import { bits, bytes, message, span, volume, when } from './common';
import { Chart } from './Health';

const percent = (n: number) => `${Math.round(n)}%`;
const ms = (n: number) => `${n < 10 ? n.toFixed(1) : Math.round(n)} ms`;
const speed = (n: number) => bits(n * 1e6);
const RANGES = [[1, '1 hour'], [24, '24 hours'], [168, '7 days']] as const;
const STATES = { running: ['Running', 'text-green-400'], stopped: ['Stopped', 'text-red-400'], changing: ['Starting or stopping', 'text-yellow-400'], missing: ['Not installed', 'text-red-400'], unknown: ['Could not be read', 'text-cyber-muted'] } as const;

const State: React.FC<{ c: Computer }> = ({ c }) => (
  <>{c.problems.map((p) => <span key={p} className="block text-red-400">{p}</span>)}
    {c.isolated && <span className="block text-yellow-400">Isolated</span>}
    {c.stale ? <span className="block text-cyber-muted">Last report {when(c.reported_at)}</span> : !c.problems.length && !c.isolated ? <span className="text-green-400">No problems</span> : null}</>
);

const Setup: React.FC = () => (
  <div className="cyber-card p-5 text-sm text-cyber-text space-y-3 max-w-2xl">
    <h2 className="font-semibold">See how your computers are doing</h2>
    <p className="text-cyber-muted">The agent can report load, memory, disks, services, Wi-Fi and how well the computer reaches the internet, every two minutes.</p>
    <p>Add this to the agent&apos;s config file on each computer, then restart the agent (version 1.5.0 or later):</p>
    <pre className="text-xs font-mono bg-cyber-bg border border-cyber-border rounded-sm p-2 overflow-x-auto">{'"computer": {\n  "always_on": true,\n  "services": ["nginx"],\n  "processes": true,\n  "wifi": true\n}'}</pre>
    <p className="text-cyber-muted">Leave out what you do not want reported. &quot;always_on&quot; is for servers: it alerts you when one restarts or stops reporting. Nothing here can change what an agent reports, or anything on the computer.</p>
  </div>
);

const Graph: React.FC<{ title: string; now: string; note?: string; children?: React.ReactNode }> = ({ title, now, note, children }) => (
  <section className="cyber-card p-4 min-w-0" aria-label={title}><h3 className="flex items-baseline gap-2 mb-1"><span className="text-xs text-cyber-muted">{title}</span><span className="text-sm text-cyber-text font-semibold">{now}</span>{note && <span className="text-[11px] text-cyber-muted font-normal">{note}</span>}</h3>{children}</section>
);

const Detail: React.FC<{ d: ComputerDetail; readOnly: boolean }> = ({ d, readOnly }) => {
  const has = (k: 'cpu' | 'mem' | 'signal' | 'in_bps' | 'gateway_ms' | 'internet_ms' | 'mbps') => d.series.filter((r) => r[k] != null).length > 1;
  const chart = { hours: d.hours, gap: d.step_s * 2500, rows: d.series }, speeds = d.series.filter((r) => r.mbps != null);
  const way = [d.gateway_ms != null && `router ${ms(d.gateway_ms)}`, d.internet_ms != null && `internet ${ms(d.internet_ms)}`].filter(Boolean).join(', ');
  const tested = has('gateway_ms') || has('internet_ms');
  return (
    <div className="space-y-3 min-w-0">
      {d.problems.map((p) => <p key={p} className="text-sm text-red-400" role="status">{p}</p>)}
      {d.stale && <p className="text-sm text-yellow-400">Last report {when(d.reported_at)}. What follows may be out of date.</p>}
      <div className="grid gap-3 lg:grid-cols-2 items-start">
        {d.cpu != null && <Graph title="Processor" now={percent(d.cpu)} note={d.cores === 1 ? '1 core' : `${d.cores} cores`}>{has('cpu') && <Chart {...chart} keys={['cpu']} format={percent} max={100} label="Processor load, average of each step" />}</Graph>}
        {d.mem != null && <Graph title="Memory" now={percent(d.mem)} note={`${bytes(d.mem_used)} of ${bytes(d.mem_total)}${d.swap_total ? `, swap ${bytes(d.swap_used)}` : ''}`}>{has('mem') && <Chart {...chart} keys={['mem']} format={percent} max={100} label="Memory in use, average of each step" />}</Graph>}
        {d.in_bps != null && <Graph title="Traffic" now={`${bits(d.in_bps)} in, ${bits(d.out_bps)} out`}>{has('in_bps') && <Chart {...chart} keys={['in_bps', 'out_bps']} format={bits} label="Traffic received and sent, average of each step" />}</Graph>}
        {(way || tested) && <Graph title="Time to reach" now={way || 'no answer'}>{tested && <Chart {...chart} keys={['gateway_ms', 'internet_ms']} format={ms} label="Time to reach the router and the internet, average of each step" />}</Graph>}
        {d.wifi && <Graph title="Wi-Fi" now={`${d.wifi.signal}%`} note={[d.wifi.name, d.wifi.rate ? `linked at ${speed(d.wifi.rate)}` : ''].filter(Boolean).join(', ')}>{has('signal') && <Chart {...chart} keys={['signal']} format={percent} max={100} label="Wi-Fi signal, average of each step" />}</Graph>}
        {d.mbps != null && <Graph title="Download speed" now={speed(d.mbps)} note={`measured ${when(d.mbps_at)}`}>{has('mbps') && <Chart {...chart} gap={13 * 3600e3} rows={speeds} keys={['mbps']} format={speed} label="Download speed, measured every six hours" />}</Graph>}
        {d.disks.length > 0 && <section className="cyber-card p-4" aria-label="Disks"><h3 className="text-xs text-cyber-muted">Disks</h3><ul className="mt-2 space-y-3">{d.disks.map((x) => (
          <li key={x.name} className="text-xs"><div className="flex gap-3"><span className="font-mono text-cyber-text break-all">{x.name}</span><span className="ml-auto whitespace-nowrap text-cyber-text">{percent(x.percent)} full{x.full && <span className="text-red-400"> · almost full</span>}</span></div>
            <div className="mt-1 h-1.5 bg-cyber-border/40 rounded-xs" aria-hidden="true"><div className="h-full rounded-xs" style={{ width: `${x.percent}%`, background: '#1fa588' }} /></div>
            <p className="text-[11px] text-cyber-muted mt-0.5">{volume(Math.max(0, x.total - x.used))} free of {volume(x.total)}</p></li>))}</ul></section>}
        {d.services.length > 0 && <section className="cyber-card p-4" aria-label="Services"><h3 className="text-xs text-cyber-muted">Services</h3><ul className="mt-2 space-y-1.5">{d.services.map((x) => <li key={x.name} className="text-xs flex gap-3"><span className="font-mono text-cyber-text break-all">{x.name}</span><span className={`ml-auto whitespace-nowrap ${STATES[x.state][1]}`}>{STATES[x.state][0]}</span></li>)}</ul></section>}
        {d.processes.length > 0 && <section className="cyber-card p-4" aria-label="Busiest programs"><h3 className="text-xs text-cyber-muted">Busiest programs</h3><table className="w-full text-xs mt-2"><thead><tr className="text-left text-cyber-muted"><th className="font-normal py-1">Program</th><th className="font-normal text-right">Processor</th><th className="font-normal text-right">Memory</th></tr></thead>
          <tbody>{d.processes.map((x, i) => <tr key={i}><td className="text-cyber-text font-mono break-all py-0.5">{x.name}</td><td className="text-right text-cyber-text">{x.cpu.toFixed(1)}%</td><td className="text-right text-cyber-text whitespace-nowrap">{bytes(x.mem)}</td></tr>)}</tbody></table></section>}
        <section className="cyber-card p-4" aria-label="Details"><dl className="text-xs grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5">{([['System', d.os], ['Running for', d.uptime_s ? span(d.uptime_s) : null], ['Kind', d.always_on ? 'Always on' : 'Not always on, so it may go offline without an alert'], ['Addresses', d.ip_addresses.join(', ')], ['Agent', d.agent_version], ['Last report', when(d.reported_at)]] as const).filter(([, v]) => v).map(([k, v]) => <React.Fragment key={k}><dt className="text-cyber-muted">{k}</dt><dd className="text-cyber-text wrap-break-word min-w-0">{v}</dd></React.Fragment>)}</dl>
          {!readOnly && <p className="text-xs mt-3"><Link to="/endpoints" className="text-cyber-accent hover:underline">Manage its agent</Link></p>}</section>
      </div>
      <p className="text-[11px] text-cyber-muted">Kept for 7 days. What is reported is set in the agent&apos;s own config file.</p>
    </div>
  );
};

export const ComputersView: React.FC = () => {
  const readOnly = useReadOnly(), [open, setOpen] = useState(''), [hours, setHours] = useState(24);
  const list = useQuery({ queryKey: ['network', 'computers'], queryFn: getComputers, refetchInterval: 30000 });
  const one = useQuery({ queryKey: ['network', 'computer', open, hours], queryFn: () => getComputer(open, hours), enabled: !!open, refetchInterval: 60000, placeholderData: (old) => (old?.id === open ? old : undefined) });
  const error = open ? one.error && !one.data && one.error : list.error && !list.data && list.error;
  const back = <button type="button" className="text-xs text-cyber-accent hover:underline" onClick={() => setOpen('')}>All computers</button>;
  if (error) return <div className="cyber-card p-4 space-y-2">{open && back}<p className="text-sm text-red-400" role="alert">{message(error)}</p></div>;
  if (open) return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-x-4 gap-y-2 items-center">{back}<h2 className="text-base font-semibold text-cyber-text break-all">{one.data?.hostname ?? 'Computer'}</h2>
        <div className="flex gap-1" role="group" aria-label="Range">{RANGES.map(([h, t]) => <button key={h} type="button" aria-pressed={hours === h} onClick={() => setHours(h)} className={`text-xs px-2.5 py-1.5 rounded-sm border ${hours === h ? 'border-cyber-accent text-cyber-accent' : 'border-cyber-border text-cyber-muted hover:text-cyber-text'}`}>{t}</button>)}</div></div>
      {one.data ? <Detail d={one.data} readOnly={readOnly} /> : <div className="cyber-card p-6 text-sm text-cyber-muted">Loading</div>}
    </div>
  );
  if (!list.data) return <div className="cyber-card p-6 text-sm text-cyber-muted">Loading</div>;
  if (!list.data.length) return <Setup />;
  return (
    <div className="cyber-card overflow-x-auto"><table className="w-full text-sm">
      <thead><tr className="text-left text-xs text-cyber-muted border-b border-cyber-border"><th className="px-3 py-2">Computer</th><th className="px-3 py-2">State</th><th className="px-3 py-2 text-right hidden sm:table-cell">Processor</th><th className="px-3 py-2 text-right hidden sm:table-cell">Memory</th><th className="px-3 py-2 text-right hidden sm:table-cell">Fullest disk</th><th className="px-3 py-2 text-right hidden sm:table-cell">Wi-Fi</th></tr></thead>
      <tbody>{list.data.map((c) => (
        <tr key={c.id} className="border-b border-cyber-border/50">
          <td className="px-3 py-2"><button type="button" onClick={() => setOpen(c.id)} className="text-left text-cyber-text hover:text-cyber-accent wrap-break-word">{c.hostname}</button><span className="block text-xs text-cyber-muted">{c.os}{c.always_on ? ', always on' : ''}</span></td>
          <td className="px-3 py-2 text-xs"><State c={c} /><span className="block text-cyber-muted sm:hidden">{[c.cpu != null && `Processor ${percent(c.cpu)}`, c.mem != null && `memory ${percent(c.mem)}`, c.disk != null && `disk ${percent(c.disk)}`, c.wifi && `Wi-Fi ${percent(c.wifi.signal)}`].filter(Boolean).join(', ')}</span></td>
          {[c.cpu, c.mem, c.disk, c.wifi?.signal ?? null].map((v, i) => <td key={i} className={`px-3 py-2 text-right text-xs hidden sm:table-cell ${c.stale ? 'text-cyber-muted' : 'text-cyber-text'}`}>{v == null ? '' : percent(v)}</td>)}
        </tr>))}</tbody>
    </table></div>
  );
};
