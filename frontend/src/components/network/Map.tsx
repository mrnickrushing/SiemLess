import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { getMap, type MapLink, type MapNode } from '../../api/network';
import { bits, HOW, KINDS, message, when } from './common';

const COLOR: Record<string, string> = { down: '#f87171', new: '#facc15', online: '#4ade80', offline: '#8892a4', unknown: '#8892a4' };
const STATE: Record<string, string> = { down: 'Down', new: 'New', online: 'Online', offline: 'Offline', unknown: 'Not scanned' };
const DASH: Record<MapLink['how'], string | undefined> = { reported: undefined, seen: '6 4', shared: '2 4' };
const ROW = 46, STEP = 250, BOX = 190, TOP = 8;
const cut = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const trouble = (n: MapNode) => n.state === 'down' || n.problems.length > 0 || !!n.cves?.exploited;

/** Lays the tree out left to right: leaves take a row each, and everything else sits in the middle of what it leads to. */
function layout(nodes: MapNode[], folded: Set<string>) {
  const kids = new Map<string, MapNode[]>();
  nodes.forEach((n) => { if (n.parent) kids.set(n.parent, [...(kids.get(n.parent) ?? []), n]); });
  const at = new Map<string, { x: number; y: number; n: MapNode; hidden: number }>();
  const size = (n: MapNode): number => (kids.get(n.id) ?? []).reduce((a, k) => a + 1 + size(k), 0);
  let row = 0, depth = 0;
  const place = (n: MapNode, d: number): number => {
    const below = folded.has(n.id) ? [] : kids.get(n.id) ?? [];
    depth = Math.max(depth, d);
    const ys = below.map((k) => place(k, d + 1));
    const y = ys.length ? (ys[0] + ys[ys.length - 1]) / 2 : TOP + row++ * ROW;
    at.set(n.id, { x: d * STEP, y, n, hidden: folded.has(n.id) ? size(n) : 0 });
    return y;
  };
  nodes.filter((n) => !n.parent).forEach((n) => place(n, 0));
  return { at, kids, height: Math.max(1, row) * ROW + TOP, width: depth * STEP + BOX + 30 };
}

const describe = (n: MapNode) => [n.label, KINDS[n.kind], STATE[n.state], ...n.problems, n.cves?.exploited ? `${n.cves.exploited} vulnerabilities used by attackers` : ''].filter(Boolean).join(', ');
const linkText = (l: MapLink) => [HOW[l.how], l.port && `port ${l.port}`, l.far_port && `to ${l.far_port}`, !l.up && 'down', l.speed > 0 && bits(l.speed), l.up && l.how !== 'shared' && l.out_bps != null && `${bits(l.out_bps)} out, ${bits(l.in_bps)} in`].filter(Boolean).join(', ');

export const NetworkMapView: React.FC<{ probe: string; onOpen: (device: string) => void; open: string | null }> = ({ probe, onOpen, open }) => {
  const { data: m, error, isLoading } = useQuery({ queryKey: ['network', 'map', probe], queryFn: () => getMap(probe), refetchInterval: 60000 });
  const [folded, setFolded] = useState<Set<string>>(new Set()), [all, setAll] = useState(false), [hover, setHover] = useState<MapNode | null>(null);
  if (!m) return <p className={`p-6 text-sm ${error ? 'text-red-400' : 'text-cyber-muted'}`} role={error ? 'alert' : 'status'}>{error ? message(error) : isLoading ? 'Loading the map' : ''}</p>;
  const { at, kids, height, width } = layout(m.nodes, folded);
  const fold = (id: string) => { const s = new Set(folded); if (!s.delete(id)) s.add(id); setFolded(s); };
  const name = (id: string) => at.get(id)?.n.label ?? m.nodes.find((n) => n.id === id)?.label ?? '';
  const loose = all ? m.unplaced : m.unplaced.slice(0, 12);
  return (
    <div className="p-4 space-y-4">
      {m.nodes.length > 0 && <>
        <ul className="flex flex-wrap gap-x-5 gap-y-1 text-[11px] text-cyber-muted" aria-label="Legend">
          {(Object.keys(HOW) as MapLink['how'][]).map((h) => <li key={h} className="flex items-center gap-2"><svg width="28" height="4" aria-hidden="true"><line x1="0" y1="2" x2="28" y2="2" stroke="#8892a4" strokeWidth="2" strokeDasharray={DASH[h]} /></svg>{HOW[h]}</li>)}
          <li className="flex items-center gap-2"><svg width="28" height="4" aria-hidden="true"><line x1="0" y1="2" x2="28" y2="2" stroke="#f87171" strokeWidth="2" /></svg>Connection is down</li>
        </ul>
        <div className="overflow-auto max-h-[70vh] border border-cyber-border/50 rounded-sm">
          <svg width={width} height={height + 8} role="group" aria-label="Network map" className="block">
            {[...at.values()].map(({ x, y, n }) => {
              const p = n.parent ? at.get(n.parent) : null, l = n.link;
              if (!p || !l) return null;
              const x1 = p.x + BOX + 6, y1 = p.y + 18, x2 = x + 4, y2 = y + 18, mid = x1 + 14;
              return <g key={`l${n.id}`}><path d={`M${x1} ${y1} H${mid} V${y2} H${x2}`} fill="none" stroke={l.up ? '#8892a4' : '#f87171'} strokeWidth="2" strokeDasharray={DASH[l.how]} strokeLinejoin="round" /><title>{linkText(l)}</title>
                {l.port && <text x={mid + 5} y={y2 - 4} fontSize="9" fill="#8892a4" stroke="#1a1f2e" strokeWidth="3" paintOrder="stroke">{cut(l.port, 8)}</text>}</g>;
            })}
            {[...at.values()].map(({ x, y, n, hidden }) => (
              <g key={n.id} transform={`translate(${x + 4},${y})`} onMouseEnter={() => setHover(n)} onMouseLeave={() => setHover(null)}>
                <g role="button" tabIndex={n.device_id ? 0 : -1} aria-label={describe(n)} className={n.device_id ? 'cursor-pointer' : ''} onClick={() => n.device_id && onOpen(n.device_id)} onFocus={() => setHover(n)} onKeyDown={(e) => { if ((e.key === 'Enter' || e.key === ' ') && n.device_id) { e.preventDefault(); onOpen(n.device_id); } }}>
                  <rect width={BOX} height="36" rx="4" fill="#0f1117" stroke={open && open === n.device_id ? '#2dd4aa' : trouble(n) ? '#f87171' : '#2a3148'} strokeWidth={open && open === n.device_id ? 2 : 1} strokeDasharray={n.device_id ? undefined : '3 3'} />
                  <circle cx="12" cy="13" r="4" fill={COLOR[n.state]} />
                  <text x="22" y="16" fontSize="12" fontWeight={n.managed ? 600 : 400} fill="#e2e8f0">{cut(n.label, 23)}</text>
                  <text x="22" y="29" fontSize="10" fill={trouble(n) ? '#f87171' : '#8892a4'}>{cut(n.problems[0] ?? (n.state === 'down' ? 'Down' : n.cves?.exploited ? 'Has vulnerabilities in use' : [n.ip !== n.label && n.ip, KINDS[n.kind]].filter(Boolean).join(' · ')), 30)}</text>
                </g>
                {kids.has(n.id) && <g role="button" tabIndex={0} aria-label={folded.has(n.id) ? `Show the ${hidden} devices behind ${n.label}` : `Hide what is behind ${n.label}`} aria-expanded={!folded.has(n.id)} className="cursor-pointer" onClick={() => fold(n.id)} onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fold(n.id); } }}>
                  <rect x={BOX - 24} y="6" width="28" height="24" fill="transparent" /><circle cx={BOX} cy="18" r="8" fill="#1a1f2e" stroke="#2a3148" /><text x={BOX} y="21.5" textAnchor="middle" fontSize={folded.has(n.id) ? 9 : 12} fill="#e2e8f0">{folded.has(n.id) ? hidden : '−'}</text></g>}
              </g>))}
          </svg>
        </div>
        <p className="text-xs text-cyber-muted min-h-8" aria-live="polite">{hover ? <><span className="text-cyber-text">{describe(hover)}.</span> {hover.link ? `${linkText(hover.link)}.` : ''}</> : m.mapped_at ? `Connections as of ${when(m.mapped_at)}. They are read every half hour.` : ''}</p>
        {m.loops.length > 0 && <div className="text-xs text-cyber-muted"><h3 className="text-cyber-text">More connections</h3><ul>{m.loops.map((l) => <li key={l.from + l.to}>{name(l.from)} to {name(l.to)}: {linkText(l)}</li>)}</ul></div>}
      </>}
      {m.managed === 0 && <div className="text-sm text-cyber-muted space-y-2 max-w-2xl"><p className="text-cyber-text">Nothing says yet how these devices are connected.</p>
        <p>Switches and routers know. Switch SNMP on in them and add them to the agent&apos;s config file on its own machine, then restart the agent (version 1.3.0 or later):</p>
        <pre className="text-xs font-mono bg-cyber-bg border border-cyber-border rounded-sm p-2 overflow-x-auto">{'"snmp": [\n  {"devices": ["192.168.1.2"], "user": "siemless", "auth": "sha256",\n   "auth_password": "…", "priv_password": "…"}\n]'}</pre>
        <p>The agent only reads. The passwords stay in that file: this server never sees them, and nobody here can add a device.</p></div>}
      {m.unplaced.length > 0 && <div><h3 className="text-xs text-cyber-text">{m.managed ? `On the network, place unknown (${m.unplaced.length + m.hidden})` : `On ${m.networks.join(', ')} (${m.unplaced.length + m.hidden})`}</h3>
        <ul className="mt-2 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">{loose.map((n) => <li key={n.id}><button type="button" onClick={() => n.device_id && onOpen(n.device_id)} className={`w-full text-left border rounded-sm px-2.5 py-1.5 text-xs flex gap-2 items-baseline ${open === n.device_id ? 'border-cyber-accent' : 'border-cyber-border'}`} aria-label={describe(n)}><span className="w-2 h-2 rounded-full shrink-0" style={{ background: COLOR[n.state] }} aria-hidden="true" /><span className="text-cyber-text truncate">{n.label}</span>{n.ip !== n.label && <span className="text-cyber-muted ml-auto font-mono">{n.ip}</span>}</button></li>)}</ul>
        {m.unplaced.length > 12 && <button type="button" className="text-xs text-cyber-accent hover:underline mt-2" onClick={() => setAll(!all)}>{all ? 'Show fewer' : `Show all ${m.unplaced.length}`}</button>}
        {all && m.hidden > 0 && <p className="text-xs text-cyber-muted">{m.hidden} more are in the list.</p>}</div>}
    </div>
  );
};
