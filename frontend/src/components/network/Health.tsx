import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { checkCves, getTraffic, ignoreCve, setProduct, watchPort, type Cve, type Health, type Port } from '../../api/network';
import { bits, bytes, message, span, when } from './common';

const SERIES = { in: ['Received', '#1fa588'], out: ['Sent', '#8a7bff'], cpu: ['Processor', '#1fa588'], mem: ['Memory', '#1fa588'], in_bps: ['Received', '#1fa588'], out_bps: ['Sent', '#8a7bff'], gateway_ms: ['Router', '#1fa588'], internet_ms: ['Internet', '#8a7bff'], signal: ['Wi-Fi signal', '#1fa588'], mbps: ['Download speed', '#1fa588'] } as const;
type Key = keyof typeof SERIES;
const clock = (t: number) => new Date(t).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });

const day = (t: number) => new Date(t).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });

/** A day on one axis, with gaps where nothing was measured. */
export const Chart: React.FC<{ hours?: number; gap?: number; height?: number; rows: ({ at: string } & Partial<Record<Key, number | null>>)[]; keys: Key[]; format: (n: number) => string; max?: number; label: string }> = ({ rows, keys, format, max, label, hours = 24, gap = 900e3, height = 92 }) => {
  const data: Record<string, number | null>[] = [];
  rows.forEach((r) => {
    const t = +new Date(r.at), last = data[data.length - 1]?.t;
    if (last && t - last > gap) data.push({ t: last + 1, ...Object.fromEntries(keys.map((k) => [k, null])) });
    data.push({ t, ...Object.fromEntries(keys.map((k) => [k, r[k] ?? null])) });
  });
  return (
    <figure aria-label={label}>
      {keys.length > 1 && <figcaption className="flex gap-4 text-[11px] text-cyber-text mb-1">{keys.map((k) => <span key={k} className="flex items-center gap-1.5"><span className="w-3 h-0.5" style={{ background: SERIES[k][1] }} />{SERIES[k][0]}</span>)}</figcaption>}
      <ResponsiveContainer width="100%" height={height}>
        <LineChart data={data} margin={{ top: 4, right: 6, bottom: 0, left: 0 }}>
          <CartesianGrid stroke="#2a3148" vertical={false} />
          <XAxis dataKey="t" type="number" domain={[Date.now() - hours * 3600e3, Date.now()]} tickFormatter={hours > 24 ? day : clock} tick={{ fill: '#8892a4', fontSize: 10 }} stroke="#2a3148" tickCount={4} />
          <YAxis domain={[0, max ?? 'auto']} tickFormatter={format} tick={{ fill: '#8892a4', fontSize: 10 }} stroke="transparent" width={78} tickCount={3} />
          <Tooltip isAnimationActive={false} contentStyle={{ background: '#0f1117', border: '1px solid #2a3148', fontSize: 12 }} labelStyle={{ color: '#8892a4' }} itemStyle={{ color: '#e2e8f0' }} labelFormatter={(t) => (hours > 24 ? when(new Date(Number(t)).toISOString()) : clock(Number(t)))} formatter={(v, k) => [format(Number(v)), SERIES[k as Key]?.[0] ?? String(k)]} />
          {keys.map((k) => <Line key={k} dataKey={k} stroke={SERIES[k][1]} strokeWidth={2} strokeLinecap="round" dot={data.length < 3} activeDot={{ r: 4 }} isAnimationActive={false} />)}
        </LineChart>
      </ResponsiveContainer>
    </figure>
  );
};

const percent = (n: number) => `${Math.round(n)}%`;
const Load: React.FC<{ title: string; value: number | null; extra?: string; rows: Health['history']; k: 'cpu' | 'mem' }> = ({ title, value, extra, rows, k }) => (value == null ? null : (
  <div><div className="flex items-baseline gap-2"><span className="text-xs text-cyber-muted">{title}</span><span className="text-sm text-cyber-text font-semibold">{percent(value)}</span>{extra && <span className="text-[11px] text-cyber-muted">{extra}</span>}</div>
    {rows.length > 1 && <Chart rows={rows} keys={[k]} format={percent} max={100} label={`${title} over the last 24 hours, highest of each five minutes`} />}</div>));

const Ports: React.FC<{ device: string; ports: Port[]; readOnly: boolean; onDone: () => void }> = ({ device, ports, readOnly, onDone }) => {
  const [open, setOpen] = useState<number | null>(null), [all, setAll] = useState(false);
  const traffic = useQuery({ queryKey: ['network', 'traffic', device, open], queryFn: () => getTraffic(device, open!), enabled: open !== null, refetchInterval: 60000 });
  const watch = useMutation({ mutationFn: (p: Port) => watchPort(device, p.name, !p.watched), onSuccess: onDone });
  const shown = all ? ports : ports.filter((p) => p.up || p.watched || p.down_since);
  return (
    <div className="space-y-1">
      <h3 className="text-xs text-cyber-muted">Ports: {ports.filter((p) => p.up).length} of {ports.length} connected</h3>
      <ul className="divide-y divide-cyber-border/50">{shown.map((p) => (
        <li key={p.index} className="py-1.5">
          <button type="button" className="w-full text-left text-xs flex gap-2 items-baseline" aria-expanded={open === p.index} onClick={() => setOpen(open === p.index ? null : p.index)}>
            <span className={`w-2 h-2 rounded-full shrink-0 ${p.up ? 'bg-green-400' : p.down_since ? 'bg-red-400' : 'bg-cyber-border'}`} aria-hidden="true" />
            <span className="text-cyber-text font-mono break-all">{p.name}</span>{p.alias && <span className="text-cyber-muted truncate">{p.alias}</span>}
            <span className="ml-auto text-cyber-muted whitespace-nowrap">{!p.enabled ? 'switched off' : p.up ? bits(p.speed) || 'connected' : p.down_since ? `down since ${when(p.down_since)}` : 'not connected'}</span>
          </button>
          {(p.neighbours.length > 0 || p.watched || !!p.errors) && <p className="text-[11px] text-cyber-muted pl-4">{[p.neighbours.length && `leads to ${p.neighbours.join(', ')}`, p.watched && 'watched', p.errors && `${p.errors} errors since the last reading`].filter(Boolean).join(' · ')}</p>}
          {open === p.index && (
            <div className="pl-4 pt-2 space-y-2">
              {p.in_bps != null && <p className="text-xs text-cyber-text">Now receiving {bits(p.in_bps)}, sending {bits(p.out_bps)}</p>}
              {traffic.data && traffic.data.length > 1 ? <Chart rows={traffic.data} keys={['in', 'out']} format={(n) => bits(n)} label={`Traffic on ${p.name} over the last 24 hours, highest of each five minutes`} /> : <p className="text-[11px] text-cyber-muted">{traffic.isLoading ? 'Loading' : 'Traffic shows up after a few readings, two minutes apart.'}</p>}
              {p.learned > 0 && <p className="text-[11px] text-cyber-muted">{p.learned === 1 ? '1 device' : `${p.learned} devices`} seen through this port.</p>}
              {!readOnly && <div><button type="button" className="cyber-btn-secondary text-xs px-3 py-1" disabled={watch.isPending} onClick={() => watch.mutate(p)}>{p.watched ? 'Stop watching this port' : 'Alert me when this port goes down'}</button>{!p.watched && p.neighbours.length > 0 && <p className="text-[11px] text-cyber-muted mt-1">It leads to another network device, so it alerts anyway.</p>}</div>}
            </div>
          )}
        </li>))}</ul>
      {shown.length < ports.length || all ? <button type="button" className="text-xs text-cyber-accent hover:underline" onClick={() => setAll(!all)}>{all ? 'Show connected ports only' : `Show all ${ports.length} ports`}</button> : null}
      {watch.error ? <p className="text-xs text-red-400" role="alert">{message(watch.error)}</p> : null}
    </div>
  );
};

const COLORS: Record<string, string> = { critical: 'text-red-400', high: 'text-orange-400', medium: 'text-yellow-400', low: 'text-cyber-text', unknown: 'text-cyber-muted' };
const Cves: React.FC<{ device: string; cve: Health['cve']; readOnly: boolean; onDone: () => void }> = ({ device, cve, readOnly, onDone }) => {
  const [all, setAll] = useState(false), [open, setOpen] = useState(''), [product, setP] = useState<string | null>(null);
  const check = useMutation({ mutationFn: () => checkCves(device), onSuccess: onDone });
  const ignore = useMutation({ mutationFn: (c: Cve) => ignoreCve(device, c.id, !c.ignored), onSuccess: onDone });
  const save = useMutation({ mutationFn: (v: string) => setProduct(device, v), onSuccess: () => { setP(null); onDone(); } });
  const busy = cve.state === 'queued' || cve.state === 'checking', live = cve.items.filter((c) => !c.ignored), shown = all ? cve.items : live.slice(0, 5);
  const bad = message(check.error) || message(ignore.error) || message(save.error);
  const count = (f: (c: Cve) => boolean) => live.filter(f).length;
  const parts = [[count((c) => c.exploited), 'used by attackers'], [count((c) => c.severity === 'critical'), 'critical'], [count((c) => c.severity === 'high'), 'high']].filter(([n]) => n).map(([n, t]) => `${n} ${t}`);
  return (
    <div className="space-y-2">
      <h3 className="text-xs text-cyber-muted">Known vulnerabilities</h3>
      {cve.product ? <p className="text-xs text-cyber-text">Matched as <span className="font-mono">{cve.product_name}</span>{cve.given ? ', as entered here' : ''}</p> : <p className="text-xs text-cyber-text">Not matched. {cve.why} This does not mean it has none.</p>}
      <div role="status" className="text-xs text-cyber-text">
        {busy ? 'Looking it up. This takes a minute or two.' : cve.state === 'failed' ? 'The vulnerability database could not be reached. Try again later.'
          : cve.state === 'unknown' && !cve.outdated ? 'The vulnerability database does not know this product, so nothing can be said.'
            : cve.at && cve.product && cve.outdated ? <span className="text-yellow-400">{live.length ? `${live.length} listed for another version, checked ${when(cve.at)}. ` : ''}This version has not been checked yet.</span>
            : cve.at && cve.product ? <>{live.length ? `${live.length}${cve.partial ? ' or more' : ''} listed for this version${parts.length ? `: ${parts.join(', ')}` : ''}` : 'None listed for this version'}<span className="text-cyber-muted">, checked {when(cve.at)}</span></> : cve.product ? 'Not checked yet.' : ''}
      </div>
      {shown.length > 0 && <ul className="space-y-1.5">{shown.map((c) => (
        <li key={c.id} className={`text-xs ${c.ignored ? 'opacity-60' : ''}`}>
          <button type="button" className="text-left w-full flex gap-2 items-baseline" aria-expanded={open === c.id} onClick={() => setOpen(open === c.id ? '' : c.id)}>
            <span className="font-mono text-cyber-text">{c.id}</span><span className={COLORS[c.severity]}>{c.score != null ? c.score.toFixed(1) : ''} {c.severity}</span>
            <span className="ml-auto text-cyber-muted">{c.ignored ? 'set aside' : c.exploited ? 'used by attackers' : ''}</span></button>
          {(!c.versioned || c.conditional) && <p className="text-[11px] text-cyber-muted">{!c.versioned ? 'Listed for every version, so it may not apply.' : 'Only together with certain hardware or software.'}</p>}
          {open === c.id && <div className="mt-1 space-y-1"><p className="text-cyber-muted wrap-break-word">{c.description}</p>
            <a className="text-cyber-accent hover:underline" href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}`} target="_blank" rel="noopener noreferrer">Details and fixes</a>
            {!readOnly && <button type="button" className="ml-4 text-cyber-muted hover:text-cyber-text" disabled={ignore.isPending} onClick={() => ignore.mutate(c)}>{c.ignored ? 'Bring back' : 'Set aside, it does not apply'}</button>}</div>}
        </li>))}</ul>}
      {cve.items.length > 5 || live.length < cve.items.length ? <button type="button" className="text-xs text-cyber-accent hover:underline" onClick={() => setAll(!all)}>{all ? 'Show fewer' : `Show all ${cve.items.length}`}</button> : null}
      {!readOnly && <div className="flex flex-wrap gap-2 items-center">
        {cve.product && <button type="button" className="cyber-btn-secondary text-xs px-3 py-1 disabled:opacity-40" disabled={busy || check.isPending} onClick={() => check.mutate()}>{cve.at ? 'Check again' : 'Check now'}</button>}
        <button type="button" className="text-xs text-cyber-muted hover:text-cyber-text" aria-expanded={product !== null} onClick={() => setP(product === null ? cve.product ?? '' : null)}>{cve.product ? 'Wrong product?' : 'Enter its product'}</button>
      </div>}
      {product !== null && <form className="space-y-1" onSubmit={(e) => { e.preventDefault(); save.mutate(product); }}>
        <label className="text-[11px] text-cyber-muted">Its name in the vulnerability database (a CPE). Leave it empty to go by what the device says.
          <input className="cyber-input w-full text-xs font-mono mt-1" value={product} maxLength={180} placeholder="cpe:2.3:o:mikrotik:routeros:7.14.2" onChange={(e) => setP(e.target.value)} /></label>
        <button type="submit" className="cyber-btn-primary text-xs px-3 py-1" disabled={save.isPending}>Save</button></form>}
      {bad && <p className="text-xs text-red-400" role="alert">{bad}</p>}
      <p className="text-[11px] text-cyber-muted">Checking sends the product and version to the US National Vulnerability Database, nothing else. Matches go by version, so a feature you do not use can still be listed. This product uses the NVD API but is not endorsed or certified by the NVD.</p>
    </div>
  );
};

export const HealthSection: React.FC<{ device: string; h: Health; readOnly: boolean }> = ({ device, h, readOnly }) => {
  const qc = useQueryClient(), done = () => { void qc.invalidateQueries({ queryKey: ['network'] }); };
  if (!h.answered_at) return <div className="text-xs space-y-1"><h3 className="text-cyber-muted">Health</h3><p className="text-yellow-400">{h.error ?? 'Waiting for the first reading.'}</p><p className="text-cyber-muted">Check that SNMP is on in the device, that it lets the agent&apos;s address in, and that the credentials in the agent&apos;s config are right.</p></div>;
  return (
    <div className="space-y-4">
      {h.problems.map((p) => <p key={p} className="text-xs text-red-400" role="status">{p}</p>)}
      {h.stale && <p className="text-xs text-yellow-400">Last reading {when(h.answered_at)}{h.error ? `: ${h.error}` : ''}. What follows may be out of date.</p>}
      <div className="space-y-3"><Load title="Processor" value={h.cpu} rows={h.history} k="cpu" />
        <Load title="Memory" value={h.mem} rows={h.history} k="mem" extra={h.mem_total ? `${bytes(h.mem_used ?? 0)} of ${bytes(h.mem_total)}` : undefined} /></div>
      <dl className="text-xs grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5">{([['Running for', h.uptime_s != null ? span(h.uptime_s) : null], ['Model', h.model], ['Firmware', h.firmware], ['Serial number', h.serial], ['Describes itself as', h.descr]] as const).filter(([, v]) => v).map(([k, v]) => <React.Fragment key={k}><dt className="text-cyber-muted">{k}</dt><dd className="text-cyber-text wrap-break-word min-w-0">{v}</dd></React.Fragment>)}</dl>
      {h.ports.length > 0 && <Ports device={device} ports={h.ports} readOnly={readOnly} onDone={done} />}
      <Cves device={device} cve={h.cve} readOnly={readOnly} onDone={done} />
    </div>
  );
};
