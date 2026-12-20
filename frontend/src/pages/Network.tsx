import React, { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Network as NetworkIcon, Search, X } from 'lucide-react';
import {
  changeDevice, changeProbe, forgetDevice, inspectDevice, getDevice, getDevices, getNetwork, getProbeHistory, getTool, markAllKnown, startScan, startTool,
  type Device, type DeviceDetail, type DeviceFilter, type Inspection, type Probe, type Sample, type ToolRun,
} from '../api/network';
import { KINDS, message, when } from '../components/network/common';
import { HealthSection } from '../components/network/Health';
import { ConfigSection } from '../components/network/Configs';
import { NetworkMapView } from '../components/network/Map';
import { TrafficView } from '../components/network/Traffic';
import { AppsView } from '../components/network/Apps';
import { RemoteView } from '../components/network/Remote';
import { ComputersView } from '../components/network/Computers';
import { useReadOnly } from '../context/AuthContext';

const scanning = (p: Probe) => p.scan?.status === 'queued' || p.scan?.status === 'running';
const state = (d: Pick<Device, 'down_since' | 'known' | 'online'>): [string, string] => (d.down_since ? ['Down', 'text-red-400'] : !d.known ? ['New', 'text-yellow-400'] : d.online ? ['Online', 'text-green-400'] : ['Offline', 'text-cyber-muted']);
const Trouble: React.FC<{ text: string }> = ({ text }) => (text ? <p className="text-sm text-red-400" role="alert">{text}</p> : null);

/** A day of checks, half an hour per bar. */
const Day: React.FC<{ rows: Sample[]; label: string }> = ({ rows, label }) => {
  if (!rows.length) return <p className="text-xs text-cyber-muted">No checks yet. They run every minute.</p>;
  const cells = Array.from({ length: 48 }, () => ({ ok: 0, failed: 0 }));
  const end = Date.now();
  let ok = 0, failed = 0;
  rows.forEach((r) => {
    const i = 47 - Math.floor((end - +new Date(r.at)) / 1800e3);
    if (i >= 0 && i < 48) { cells[i].ok += r.ok; cells[i].failed += r.failed; }
    ok += r.ok; failed += r.failed;
  });
  const timed = rows.filter((r) => r.ms != null), avg = timed.reduce((a, r) => a + (r.ms ?? 0), 0) / (timed.length || 1);
  const text = `${label} ${ok + failed ? Math.floor((ok / (ok + failed)) * 1000) / 10 : 0}% of checks in the last 24 hours${avg ? `, answers in ${avg < 10 ? avg.toFixed(1) : Math.round(avg)} ms` : ''}`;
  return (
    <div>
      <p className="text-xs text-cyber-text">{text}</p>
      <div className="flex gap-px h-5 mt-1.5" aria-hidden="true">{cells.map((c, i) => <span key={i} className={`flex-1 ${!c.ok && !c.failed ? 'bg-cyber-border/40' : !c.failed ? 'bg-green-400' : c.ok ? 'bg-yellow-400' : 'bg-red-400'}`} />)}</div>
      <div className="flex justify-between text-[10px] text-cyber-muted mt-0.5" aria-hidden="true"><span>24 h ago</span><span>Now</span></div>
    </div>
  );
};

const ProbeCard: React.FC<{ p: Probe }> = ({ p }) => {
  const qc = useQueryClient(), readOnly = useReadOnly();
  const done = () => { void qc.invalidateQueries({ queryKey: ['network'] }); };
  const scan = useMutation({ mutationFn: (cidr: string) => startScan(p.id, cidr), onSuccess: done });
  const change = useMutation({ mutationFn: (body: Parameters<typeof changeProbe>[1]) => changeProbe(p.id, body), onSuccess: done });
  const day = useQuery({ queryKey: ['network', 'probe', p.id], queryFn: () => getProbeHistory(p.id), refetchInterval: 60000 });
  const s = p.scan;
  const line = scanning(p) ? (s?.status === 'queued' ? 'Waiting for the agent to start the scan' : `Scanning, ${s?.scanned} of ${s?.total} addresses`) : s ? `${s.status === 'failed' ? `Last scan failed: ${s.error}` : `Scanned ${s.cidr}`}, ${when(s.finished_at)}` : 'Not scanned yet';
  const net = !p.online ? ['Offline', 'text-red-400'] : p.isolated ? ['Isolated', 'text-yellow-400'] : p.internet_up === false ? ['Internet is down', 'text-yellow-400'] : ['Online', 'text-green-400'];
  return (
    <section className="cyber-card p-4 space-y-3" aria-label={`Probe ${p.hostname}`}>
      <div className="flex items-baseline gap-3"><h2 className="text-sm font-semibold text-cyber-text truncate">{p.hostname}</h2><span className={`text-xs ml-auto shrink-0 ${net[1]}`}>{net[0]}</span></div>
      <p className="text-xs text-cyber-muted" role="status">{p.online ? line : `Last seen ${when(p.last_seen)}`}</p>
      <ul className="space-y-1">{p.networks.map((c) => (
        <li key={c} className="flex items-center gap-2"><span className="font-mono text-sm text-cyber-text">{c}</span>
          {!readOnly && <button type="button" className="cyber-btn-secondary text-xs px-3 py-1 ml-auto disabled:opacity-40" disabled={!p.online || p.isolated || scanning(p) || scan.isPending} onClick={() => scan.mutate(c)} aria-label={`Scan ${c} now`}>Scan now</button>}
        </li>))}</ul>
      {!p.networks.length && <p className="text-xs text-cyber-muted">No networks in reach: it is away from its router, or its config lists none.</p>}
      <div><h3 className="text-xs text-cyber-muted mb-1">Internet connection</h3><Day rows={day.data ?? []} label="Worked in" />
        {p.outages[0] && <p className="text-xs text-cyber-muted mt-1">Last outage: {when(p.outages[0].start)} to {when(p.outages[0].end)}</p>}</div>
      {!readOnly && (
        <div className="flex flex-wrap gap-4 text-xs text-cyber-muted items-center">
          <label className="flex items-center gap-2">Scan by itself
            <select className="cyber-select text-xs py-1" value={p.scan_interval_hours} disabled={change.isPending} onChange={(e) => change.mutate({ scan_interval_hours: Number(e.target.value) })}>
              <option value={1}>every hour</option><option value={6}>every 6 hours</option><option value={24}>once a day</option><option value={0}>never</option>
            </select></label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={p.alert_new} disabled={change.isPending} onChange={(e) => change.mutate({ alert_new: e.target.checked })} />Alert about new devices</label>
          {p.snmp && <label className="flex items-center gap-2"><input type="checkbox" checked={p.cve_daily} disabled={change.isPending} onChange={(e) => change.mutate({ cve_daily: e.target.checked })} />Look for known vulnerabilities daily, by sending products and versions to the US National Vulnerability Database</label>}
        </div>
      )}
      <Trouble text={message(scan.error) || message(change.error)} />
    </section>
  );
};

const Tools: React.FC<{ probes: Probe[]; target: { ip: string } | null }> = ({ probes, target: wanted }) => {
  const usable = probes.filter((p) => p.online && !p.isolated);
  const [probe, setProbe] = useState(''), [tool, setTool] = useState('ping'), [target, setTarget] = useState(''), [ports, setPorts] = useState('22, 80, 443, 445, 3389'), [bad, setBad] = useState(''), [run, setRun] = useState<ToolRun | null>(null);
  useEffect(() => { if (wanted) setTarget(wanted.ip); }, [wanted]);
  const chosen = usable.find((p) => p.id === probe)?.id ?? usable[0]?.id ?? '';
  const start = useMutation({ mutationFn: startTool, onSuccess: setRun });
  const poll = useQuery({ queryKey: ['network', 'tool', run?.id], queryFn: () => getTool(run!.id), enabled: !!run && run.status !== 'failed', refetchInterval: (q) => (q.state.data && ['done', 'failed'].includes(q.state.data.status) ? false : 1500) });
  const r = poll.data ?? run, busy = start.isPending || (!!r && !['done', 'failed'].includes(r.status) && !poll.error), x = r?.result;
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const list = ports.split(/[\s,]+/).filter(Boolean).map(Number);
    if (!/^[A-Za-z0-9_][A-Za-z0-9_.:-]*$/.test(target.trim())) { setBad('Enter an address or a name.'); return; }
    if (tool === 'port' && (!list.length || list.length > 32 || list.some((p) => !Number.isInteger(p) || p < 1 || p > 65535))) { setBad('Enter 1 to 32 ports between 1 and 65535.'); return; }
    setBad(''); setRun(null);
    start.mutate({ endpoint_id: chosen, tool, target: target.trim(), ports: tool === 'port' ? list : [] });
  };
  return (
    <section className="cyber-card p-4 space-y-3" aria-label="Network tools">
      <h2 className="text-sm font-semibold text-cyber-text">Tools</h2>
      <form onSubmit={submit} className="space-y-2">
        <div className="flex gap-2">
          <select className="cyber-select text-sm" aria-label="Tool" value={tool} onChange={(e) => { setTool(e.target.value); setRun(null); start.reset(); setBad(''); }}><option value="ping">Ping</option><option value="port">Ports</option><option value="dns">DNS</option></select>
          {usable.length > 1 && <select className="cyber-select text-sm min-w-0 flex-1" aria-label="Run from" value={chosen} onChange={(e) => setProbe(e.target.value)}>{usable.map((p) => <option key={p.id} value={p.id}>{p.hostname}</option>)}</select>}
        </div>
        <input className="cyber-input w-full text-sm" aria-label="Address or name" placeholder="192.168.1.1 or a name" value={target} maxLength={253} onChange={(e) => setTarget(e.target.value)} />
        {tool === 'port' && <input className="cyber-input w-full text-sm" aria-label="Ports" value={ports} maxLength={200} onChange={(e) => setPorts(e.target.value)} />}
        <button type="submit" className="cyber-btn-primary text-sm px-4 py-1.5 disabled:opacity-40" disabled={busy || !chosen}>{busy ? 'Waiting for the agent' : 'Run'}</button>
      </form>
      {!chosen && <p className="text-xs text-cyber-muted">No probe is online.</p>}
      <Trouble text={bad || message(start.error) || message(poll.error) || (r?.status === 'failed' ? r.error ?? '' : '')} />
      {x && !busy && (
        <dl className="text-sm text-cyber-text font-mono space-y-1" role="status">
          {r?.tool === 'ping' && <div><dt className="text-xs text-cyber-muted">{x.address}</dt><dd>{x.received} of {x.sent} answered{x.ms?.length ? `: ${x.ms.map((t) => t.toFixed(1)).join(', ')} ms` : '. Some devices ignore pings.'}</dd></div>}
          {r?.tool === 'port' && Object.entries(x.ports ?? {}).sort((a, b) => Number(a[0]) - Number(b[0])).map(([p, s]) => <div key={p} className="flex gap-3"><dt className="w-14 text-cyber-muted">{p}</dt><dd className={s === 'open' ? 'text-green-400' : ''}>{s}</dd></div>)}
          {r?.tool === 'dns' && (x.addresses ?? x.names ?? []).map((v) => <dd key={v} className="break-all">{v}</dd>)}
        </dl>
      )}
      <p className="text-[11px] text-cyber-muted">Runs on the agent. Ping and ports only reach devices on its networks.</p>
    </section>
  );
};

/** Everything the device told the agent, as text: all of it is the device's own word. */
const InspectionSection: React.FC<{ d: DeviceDetail; readOnly: boolean }> = ({ d, readOnly }) => {
  const qc = useQueryClient(), i = d.inspection, waiting = i?.status === 'waiting';
  const ask = useMutation({ mutationFn: (every: boolean) => inspectDevice(d.id, every), onSuccess: () => { void qc.invalidateQueries({ queryKey: ['network', 'device', d.id] }); } });
  if (!d.inspect && !i) return null;
  const sections = new Map<string, Inspection['facts']>();
  for (const f of i?.facts ?? []) sections.set(f.section, [...(sections.get(f.section) ?? []), f]);
  return (
    <div className="space-y-2">
      <h3 className="text-sm font-semibold text-cyber-text">What it says about itself</h3>
      <Trouble text={message(ask.error) || (i?.status === 'failed' ? i.error ?? 'The last try failed.' : '')} />
      {i?.done_at && <p className="text-xs text-cyber-muted">Asked {when(i.done_at)}{i.every ? ', every port' : ''}. Open ports: {i.ports.join(', ') || 'none of those tried'}.{!i.facts.length && ' It told nothing.'}</p>}
      {sections.size > 0 && <details><summary className="text-xs text-cyber-accent cursor-pointer">{i?.facts.length} details</summary>
        {[...sections].map(([name, facts]) => <div key={name} className="mt-2"><h4 className="text-xs font-mono text-cyber-muted">{name}</h4>
          <dl className="text-xs grid grid-cols-[minmax(0,1fr)_minmax(0,2fr)] gap-x-4 gap-y-1">{facts.map((f, n) => <React.Fragment key={n}><dt className="text-cyber-muted wrap-break-word">{f.label}</dt><dd className="text-cyber-text wrap-break-word">{f.value}</dd></React.Fragment>)}</dl></div>)}
      </details>}
      {waiting && <p className="text-xs text-cyber-muted" role="status">{i?.every ? 'Asking it, on every port. This takes up to ten minutes.' : 'Asking it. This takes about a minute.'}</p>}
      {!readOnly && d.inspect && <div className="flex gap-2">{[false, true].map((every) => <button key={String(every)} type="button" className="cyber-btn-secondary text-xs px-3 py-1.5 disabled:opacity-40" disabled={ask.isPending || waiting || !d.probe_online} onClick={() => ask.mutate(every)}>{every ? 'Inspect every port' : 'Inspect'}</button>)}</div>}
    </div>
  );
};

const DevicePanel: React.FC<{ id: string; onClose: () => void; onTool: (ip: string) => void }> = ({ id, onClose, onTool }) => {
  const qc = useQueryClient(), readOnly = useReadOnly(), key = ['network', 'device', id];
  const { data: d, error } = useQuery({ queryKey: key, queryFn: () => getDevice(id), refetchInterval: (q) => (q.state.data?.inspection?.status === 'waiting' || ['queued', 'checking'].includes(q.state.data?.health?.cve.state ?? '') || q.state.data?.config?.waiting ? 5000 : 30000) });
  const [name, setName] = useState<string | null>(null), [sure, setSure] = useState(false);
  const box = useRef<HTMLElement>(null);
  // On a narrow screen it opens below the list.
  useEffect(() => { if (box.current && box.current.getBoundingClientRect().top > window.innerHeight * 0.6) box.current.scrollIntoView({ block: 'start' }); }, []);
  const done = () => { void qc.invalidateQueries({ queryKey: ['network'] }); };
  const change = useMutation({ mutationFn: (body: Parameters<typeof changeDevice>[1]) => changeDevice(id, body), onSuccess: () => { setName(null); done(); } });
  const forget = useMutation({ mutationFn: () => forgetDevice(id), onSuccess: () => { onClose(); done(); } });
  return (
    <section ref={box} className="cyber-card p-4 space-y-4 scroll-mt-4" aria-label="Device">
      <div className="flex items-start gap-2">
        <div className="min-w-0 flex-1"><h2 className="text-base font-semibold text-cyber-text wrap-break-word">{d?.label ?? 'Device'}</h2>
          {d && <p className="text-xs"><span className={state(d)[1]}>{state(d)[0]}{d.down_since ? ` since ${when(d.down_since)}` : ''}</span>{KINDS[d.kind] && <span className="text-cyber-muted"> · looks like: {KINDS[d.kind]}</span>}</p>}</div>
        <button type="button" onClick={onClose} aria-label="Close device" className="text-cyber-muted hover:text-cyber-text"><X className="w-4 h-4" /></button>
      </div>
      <Trouble text={message(error) || message(change.error) || message(forget.error)} />
      {d && <>
        {d.risks.map((r) => <p key={r.port} className="text-xs text-orange-400">Port {r.port}: {r.why}</p>)}
        {!readOnly && (
          <div className="flex flex-wrap gap-2">
            {!d.known && <button type="button" className="cyber-btn-primary text-xs px-3 py-1.5" disabled={change.isPending} onClick={() => change.mutate({ known: true })}>I know this device</button>}
            <button type="button" className="cyber-btn-secondary text-xs px-3 py-1.5" disabled={change.isPending} onClick={() => change.mutate({ watched: !d.watched })}>{d.watched ? 'Stop watching' : 'Watch this device'}</button>
            <button type="button" className="cyber-btn-secondary text-xs px-3 py-1.5" onClick={() => setName(name === null ? d.name ?? '' : null)} aria-expanded={name !== null}>Rename</button>
            <button type="button" className="cyber-btn-secondary text-xs px-3 py-1.5" onClick={() => onTool(d.ip_address)}>Use in tools</button>
          </div>
        )}
        {name !== null && <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); change.mutate({ name }); }}><input className="cyber-input flex-1 min-w-0 text-sm" aria-label="Name" value={name} maxLength={120} placeholder={d.hostname ?? d.ip_address} onChange={(e) => setName(e.target.value)} /><button type="submit" className="cyber-btn-primary text-xs px-3" disabled={change.isPending}>Save</button></form>}
        {d.watched && !readOnly && <label className="block text-xs text-cyber-muted">What to watch
          <select className="cyber-select w-full text-sm mt-1" value={d.watch_port ?? 0} disabled={change.isPending} onChange={(e) => change.mutate({ watch_port: Number(e.target.value) })}><option value={0}>The device</option>
            {[...new Set([...d.ports.map((p) => p.port), ...(d.watch_port ? [d.watch_port] : [])])].map((p) => <option key={p} value={p}>Port {p}{d.ports.find((x) => x.port === p)?.service ? `, ${d.ports.find((x) => x.port === p)?.service}` : ''}</option>)}</select></label>}
        <InspectionSection d={d} readOnly={readOnly} />
        {d.health && <HealthSection device={d.id} h={d.health} readOnly={readOnly} />}
        {d.config && <ConfigSection device={d.id} label={d.label} b={d.config} online={d.probe_online} />}
        {(d.watched || d.history.length > 0) && <Day rows={d.history} label="Up" />}
        <dl className="text-xs grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5">
          {([['Address', d.ip_address], ['Hardware address', d.mac_address ? d.mac_address + (d.private_mac ? ' (private)' : '') : null], ['Maker of its network part', d.vendor], ['Reports name', d.hostname], ['First seen', when(d.first_seen)], ['Last seen', when(d.last_seen)], ['Found by', d.probe]] as const).filter(([, v]) => v).map(([k, v]) => <React.Fragment key={k}><dt className="text-cyber-muted">{k}</dt><dd className="text-cyber-text font-mono break-all">{v}</dd></React.Fragment>)}
          <dt className="text-cyber-muted">Open ports</dt><dd className="text-cyber-text">{d.ports.length ? d.ports.map((p) => p.service ? `${p.port} (${p.service})` : p.port).join(', ') : 'none of those tried'}</dd>
        </dl>
        {d.asset && <p className="text-xs"><Link to="/assets" className="text-cyber-accent hover:underline">Asset {d.asset.hostname}</Link><span className="text-cyber-muted"> has the same name{d.asset.cve_count ? ` and ${d.asset.cve_count} vulnerabilities` : ''}</span></p>}
        {d.alerts.length > 0 && <ul className="text-xs space-y-1">{d.alerts.map((a) => <li key={a.id}><Link to={`/alerts?alert=${a.id}`} className="text-cyber-accent hover:underline">{a.title}</Link><span className="text-cyber-muted"> {a.status.replace('_', ' ')}</span></li>)}</ul>}
        {!readOnly && <div className="text-xs">{sure
          ? <div className="space-y-2"><p className="text-cyber-muted">Its name and history are deleted, which cannot be undone. If it is still there, the next scan finds it as new.</p><button type="button" className="cyber-btn-secondary text-xs px-3 py-1 text-red-400" disabled={forget.isPending} onClick={() => forget.mutate()}>Forget it</button> <button type="button" className="text-cyber-muted px-2" onClick={() => setSure(false)}>Keep it</button></div>
          : <span className="flex gap-4">{d.known && <button type="button" className="text-cyber-muted hover:text-cyber-text" disabled={change.isPending} onClick={() => change.mutate({ known: false })}>Mark as new</button>}<button type="button" className="text-cyber-muted hover:text-red-400" onClick={() => setSure(true)}>Forget this device</button></span>}</div>}
      </>}
    </section>
  );
};

const Setup: React.FC<{ readOnly: boolean }> = ({ readOnly }) => (
  <section className="cyber-card p-6 max-w-2xl text-sm text-cyber-text space-y-3">
    <h2 className="font-semibold">See what is on your network</h2>
    <p className="text-cyber-muted">An agent on your network finds its devices, tells you about new ones and watches the ones you choose. This server does not scan anything itself.</p>
    {readOnly ? <p className="text-cyber-muted">The demo server has no network of its own to show.</p> : <>
      <ol className="list-decimal pl-5 space-y-1.5">
        <li>Pick a computer on the network that stays on: Linux, Windows or a 64-bit Raspberry Pi.</li>
        <li>Install the SiemLess agent on it, version 1.2.0 or later. Create its enrolment token under <Link to="/settings" className="text-cyber-accent hover:underline">System Settings</Link>.</li>
        <li>Add your network to its config file, then restart the agent:</li>
      </ol>
      <pre className="text-xs font-mono bg-cyber-bg border border-cyber-border rounded-sm p-2">{'"networks": ["192.168.1.0/24"]'}</pre>
      <p className="text-cyber-muted">The agent only ever looks at the networks in that file. Nothing here, and nobody on the server, can add one.</p>
    </>}
  </section>
);

export default function Network() {
  const qc = useQueryClient(), readOnly = useReadOnly();
  const [view, setView] = useState<'list' | 'map' | 'traffic' | 'computers' | 'apps' | 'remote'>('list'), [mapOf, setMapOf] = useState('');
  const [show, setShow] = useState<DeviceFilter>('all'), [typed, setTyped] = useState(''), [search, setSearch] = useState(''), [page, setPage] = useState(1), [open, setOpen] = useState<string | null>(null), [target, setTarget] = useState<{ ip: string } | null>(null), [sure, setSure] = useState(false);
  useEffect(() => { const t = setTimeout(() => { setSearch(typed.trim()); setPage(1); }, 350); return () => clearTimeout(t); }, [typed]);
  const { data, error } = useQuery({ queryKey: ['network', 'overview'], queryFn: getNetwork, refetchInterval: (q) => (q.state.data?.probes.some(scanning) ? 4000 : 20000) });
  const busy = !!data?.probes.some(scanning);
  const list = useQuery({ queryKey: ['network', 'devices', show, search, page], queryFn: () => getDevices(show, search, page), enabled: !!data?.probes.length, refetchInterval: 20000, placeholderData: (old) => old });
  useEffect(() => { if (!busy) void qc.invalidateQueries({ queryKey: ['network', 'devices'] }); }, [busy, qc]);
  const known = useMutation({ mutationFn: markAllKnown, onSettled: () => { setSure(false); void qc.invalidateQueries({ queryKey: ['network'] }); } });
  const mapProbe = data?.probes.find((p) => p.id === mapOf)?.id ?? data?.probes[0]?.id ?? '';
  const own = view === 'computers' || view === 'apps' || view === 'remote';
  const s = data?.summary, pages = list.data ? Math.max(1, Math.ceil(list.data.total / list.data.page_size)) : 1;
  const filters: [DeviceFilter, string][] = [['all', `All ${s?.devices ?? ''}`], ['new', `New ${s?.new ?? ''}`], ['down', `Down ${s?.down ?? ''}`], ['watched', `Watched ${s?.watched ?? ''}`], ['problems', 'Problems'], ['risky', 'Risky ports']];
  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-cyber-text flex items-center gap-2"><NetworkIcon className="w-5 h-5 text-cyber-accent" /> Network</h1>
        <p className="text-sm text-cyber-muted mt-1 max-w-3xl">What is on your own networks, found and watched by agents there.</p>
      </div>
      <Trouble text={message(error)} />
      {data && <div className="flex flex-wrap gap-2 items-center"><div className="flex flex-wrap gap-1" role="group" aria-label="View">{([['list', 'Devices'], ['map', 'Map'], ['traffic', 'Traffic'], ['computers', 'Computers'], ['apps', 'Cloud apps'], ['remote', 'Remote control']] as const).filter(([v]) => v !== 'remote' || !readOnly).map(([v, t]) => <button key={v} type="button" aria-pressed={view === v} onClick={() => setView(v)} className={`text-sm px-4 py-1.5 rounded-sm border ${view === v ? 'border-cyber-accent text-cyber-accent' : 'border-cyber-border text-cyber-muted hover:text-cyber-text'}`}>{t}</button>)}</div>
        {(view === 'map' || view === 'traffic') && data.probes.length > 1 && <select className="cyber-select text-sm" aria-label="Network" value={mapProbe} onChange={(e) => setMapOf(e.target.value)}>{data.probes.map((p) => <option key={p.id} value={p.id}>{p.hostname}</option>)}</select>}</div>}
      {data && view === 'computers' && <ComputersView />}
      {data && view === 'apps' && <AppsView />}
      {data && view === 'remote' && !readOnly && <RemoteView />}
      {data && !own && !data.probes.length && <Setup readOnly={readOnly} />}
      {data && !own && data.probes.length > 0 && (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_22rem] items-start">
          <div className="min-w-0 space-y-3">
          {view === 'map' ? <div className="cyber-card min-w-0"><NetworkMapView key={mapProbe} probe={mapProbe} open={open} onOpen={setOpen} /></div> : view === 'traffic' ? <TrafficView key={mapProbe} probe={mapProbe} onOpen={setOpen} /> : <div className="cyber-card min-w-0">
            <div className="p-3 border-b border-cyber-border flex flex-wrap gap-2 items-center">
              <div className="relative flex-1 min-w-48"><Search className="absolute left-2.5 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-cyber-muted" /><input className="cyber-input w-full pl-8 text-sm" aria-label="Search devices" placeholder="Search name, address or MAC" value={typed} onChange={(e) => setTyped(e.target.value)} /></div>
              <div className="flex flex-wrap gap-1" role="group" aria-label="Show">{filters.map(([v, t]) => <button key={v} type="button" aria-pressed={show === v} onClick={() => { setShow(v); setPage(1); setSure(false); }} className={`text-xs px-2.5 py-1.5 rounded-sm border ${show === v ? 'border-cyber-accent text-cyber-accent' : 'border-cyber-border text-cyber-muted hover:text-cyber-text'}`}>{t}</button>)}</div>
            </div>
            {!readOnly && show === 'new' && !search && !!s?.new && (
              <div className="px-3 py-2 border-b border-cyber-border text-xs text-cyber-muted flex gap-3 items-center">{sure
                ? <><span>Do this only if you recognize all {s.new}.</span><button type="button" className="cyber-btn-primary text-xs px-3 py-1" disabled={known.isPending} onClick={() => known.mutate()}>Mark as known</button><button type="button" onClick={() => setSure(false)}>Cancel</button></>
                : <button type="button" className="cyber-btn-secondary text-xs px-3 py-1" onClick={() => setSure(true)}>Mark all as known</button>}</div>
            )}
            <div className="px-3 empty:hidden"><Trouble text={message(list.error) || message(known.error)} /></div>
            <div className="overflow-x-auto"><table className="w-full text-sm">
              <thead><tr className="text-left text-xs text-cyber-muted border-b border-cyber-border"><th className="px-3 py-2">Device</th><th className="px-3 py-2">Address</th><th className="px-3 py-2">State</th><th className="px-3 py-2">Open ports</th><th className="px-3 py-2">Last seen</th></tr></thead>
              <tbody>{(list.data?.items ?? []).map((d) => (
                <tr key={d.id} className={`border-b border-cyber-border/50 ${open === d.id ? 'bg-cyber-border/20' : ''}`}>
                  <td className="px-3 py-2"><button type="button" onClick={() => setOpen(d.id)} className="text-left text-cyber-text hover:text-cyber-accent wrap-break-word">{d.label}</button>{KINDS[d.kind] && <span className="block text-xs text-cyber-muted">{KINDS[d.kind]}</span>}{d.health?.problems.map((p) => <span key={p} className="block text-xs text-red-400">{p}</span>)}{!!d.health?.cves?.exploited && <span className="block text-xs text-red-400">{d.health.cves.exploited} vulnerabilities used by attackers</span>}</td>
                  <td className="px-3 py-2 font-mono text-xs text-cyber-text">{d.ip_address}<span className="block text-cyber-muted">{d.mac_address}</span></td>
                  <td className={`px-3 py-2 text-xs ${state(d)[1]}`}>{state(d)[0]}{d.watched && <span className="block text-cyber-muted">watched</span>}</td>
                  <td className="px-3 py-2 text-xs text-cyber-text">{d.ports.slice(0, 6).map((p, i) => <span key={p.port} className={d.risks.some((r) => r.port === p.port) ? 'text-orange-400' : ''}>{i ? ', ' : ''}{p.port}</span>)}{d.ports.length > 6 && ` and ${d.ports.length - 6} more`}</td>
                  <td className="px-3 py-2 text-xs text-cyber-muted whitespace-nowrap">{when(d.last_seen)}</td>
                </tr>))}</tbody>
            </table></div>
            {list.data && !list.data.items.length && <p className="p-6 text-sm text-cyber-muted text-center">{show === 'all' && !search ? 'Devices appear here when the first scan ends.' : 'No device matches.'}</p>}
            {pages > 1 && <div className="p-3 flex gap-3 items-center justify-end text-xs text-cyber-muted"><button type="button" className="cyber-btn-secondary text-xs px-3 py-1 disabled:opacity-40" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button><span>Page {page} of {pages}</span><button type="button" className="cyber-btn-secondary text-xs px-3 py-1 disabled:opacity-40" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</button></div>}
          </div>}
          </div>
          <div className="space-y-5 min-w-0">
            {open && <DevicePanel key={open} id={open} onClose={() => setOpen(null)} onTool={(ip) => setTarget({ ip })} />}
            {data.probes.map((p) => <ProbeCard key={p.id} p={p} />)}
            {!readOnly && <Tools probes={data.probes} target={target} />}
          </div>
        </div>
      )}
    </div>
  );
}
