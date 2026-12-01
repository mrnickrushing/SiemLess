import React, { useCallback, useState } from 'react';
import { AppState, Linking, Pressable, StyleSheet, Text, View } from 'react-native';
import { useFocusEffect } from '@react-navigation/native';
import { NotData, NotFound } from '../api';
import { call, changed, get, useAction, useLoad, useMe } from '../data';
import { ScreenProps, useNav } from '../nav';
import { ago, C, MONO, when, words } from '../theme';
import { Ask, Badge, Button, Confirm, Empty, Facts, Link, Notice, Page, Panel, Row, Section } from '../ui';

export const KINDS: Record<string, string> = { printer: 'Printer', camera: 'Camera', server: 'Server', storage: 'Storage', windows: 'Windows computer', router: 'Router', switch: 'Switch', unknown: '' };
export const meta = (...parts: any[]) => parts.filter(Boolean).join('  ·  ');
export const scanning = (p: any) => ['queued', 'running'].includes(p?.scan?.status);
export const loadNetwork = (path: string) => get(path).catch((e) => { if (e instanceof NotData || e instanceof NotFound) return false; throw e; });
/** Reloads while something is going on, and now and then otherwise. */
export function useRefresh(reload: () => void, busy: boolean) {
  useFocusEffect(useCallback(() => {
    const t = setInterval(() => { if (AppState.currentState !== 'background') reload(); }, busy ? 4000 : 30000);
    return () => clearInterval(t);
  }, [reload, busy]));
}
const devicePath = (id: string) => '/network/devices/' + encodeURIComponent(id);
export const bytes = (n: number) => (n >= 2 ** 30 ? (n / 2 ** 30).toFixed(1) + ' GB' : Math.round(n / 2 ** 20) + ' MB');
export const days = (s: number) => (s >= 172800 ? Math.floor(s / 86400) + ' days' : s >= 7200 ? Math.floor(s / 3600) + ' hours' : Math.max(1, Math.round(s / 60)) + ' min');
export function bits(n: any): string {
  if (n === null || n === undefined) return '';
  for (const [size, unit] of [[1e9, ' Gb/s'], [1e6, ' Mb/s'], [1e3, ' kb/s']] as const) if (n >= size) return (n / size >= 100 ? Math.round(n / size) : Number((n / size).toFixed(1))) + unit;
  return Math.round(n) + ' b/s';
}

/** A day (or more) in 48 parts: the highest value of each, as columns from one baseline. Nothing measured leaves a gap. */
export function Bars({ title, now, rows, value, max, format, hours = 24 }: { title: string; now: string; rows: any[]; value: (r: any) => number | null; max?: number; format: (n: number) => string; hours?: number }) {
  const cells: (number | null)[] = Array.from({ length: 48 }, () => null), end = Date.now(), long = hours > 48 ? hours / 24 + ' days' : hours + ' hours';
  for (const r of rows || []) { const v = value(r), i = 47 - Math.floor(Math.max(0, end - +new Date(r.at)) / (hours * 75e3)); if (v !== null && v !== undefined && i >= 0 && i < 48) cells[i] = Math.max(cells[i] ?? 0, v); }
  const top = Math.max(0, ...cells.map((c) => c ?? 0)), scale = max || top || 1, any = cells.some((c) => c !== null);
  return <Panel style={h.chart}><View accessible accessibilityLabel={`${title}, ${now}.` + (any ? ` Highest in the last ${long}: ${format(top)}.` : '')}>
    <View style={h.line}><Text style={h.label}>{title}</Text><Text style={h.now}>{now}</Text></View>
    {any ? <><View style={h.bars}>{cells.map((c, i) => <View key={i} style={h.slot}>{c === null ? null : <View style={[h.bar, { height: `${Math.max(3, Math.min(100, (c / scale) * 100))}%` }]} />}</View>)}</View>
      <View style={h.line}><Text style={h.axis}>{hours > 48 ? long + ' ago' : hours + ' h ago'}</Text><Text style={h.axis}>highest {format(top)}</Text><Text style={h.axis}>Now</Text></View></> : null}
  </View></Panel>;
}
export const percent = (n: number) => Math.round(n) + '%';

/** The part of a device's screen that comes from SNMP. */
export function HealthSections({ d }: { d: any }) {
  const nav = useNav(), x = d.health;
  if (!x) return null;
  if (!x.answered_at) return <Section title="Health"><Notice text={words(x.error) || 'Waiting for the first reading.'} /><Text style={h.muted}>Check that SNMP is on in the device, that it lets the agent's address in, and that the credentials in the agent's config are right.</Text></Section>;
  const up = x.ports.filter((p: any) => p.up).length, live = x.cve.items.filter((c: any) => !c.ignored), used = live.filter((c: any) => c.exploited).length;
  const checking = ['queued', 'checking'].includes(x.cve.state);
  const cveSub = !x.cve.product ? 'Not matched, so nothing can be said' : checking ? 'Looking it up' : x.cve.state === 'unknown' && !x.cve.outdated ? 'The database does not know this product' : x.cve.state === 'failed' ? 'The last check failed' : x.cve.at && x.cve.outdated ? 'This version has not been checked yet' : x.cve.at ? (live.length ? `${live.length}${x.cve.partial ? ' or more' : ''} listed for this version` : 'None listed for this version') : 'Not checked yet';
  return <>
    {x.problems.length ? <View style={h.gap}>{x.problems.map((p: string) => <Notice key={p} text={p} />)}</View> : null}
    {x.stale ? <Text style={[h.muted, { color: C.amber }]}>Last reading {ago(x.answered_at)}{x.error ? ': ' + x.error : ''}. What follows may be out of date.</Text> : null}
    <Section title="Health">
      {x.cpu !== null ? <Bars title="Processor" now={percent(x.cpu)} rows={x.history} value={(r) => r.cpu} max={100} format={percent} /> : null}
      {x.mem !== null ? <Bars title="Memory" now={percent(x.mem) + ' of ' + bytes(x.mem_total)} rows={x.history} value={(r) => r.mem} max={100} format={percent} /> : null}
      <Facts items={[['Running for', x.uptime_s !== null && days(x.uptime_s)], ['Model', x.model], ['Firmware', x.firmware], ['Serial number', x.serial], ['Describes itself as', x.descr]]} />
      {x.ports.length ? <Row title="Ports" sub={`${up} of ${x.ports.length} connected`} onPress={() => nav.push('Ports', { device: d.id })} stripe={x.ports.some((p: any) => p.down_since) ? 'down' : 'online'} /> : null}
      <Row title="Known vulnerabilities" sub={cveSub} meta={used ? used + ' used by attackers' : undefined} stripe={used ? 'critical' : live.length ? 'medium' : 'offline'} onPress={() => nav.push('Cves', { device: d.id })} />
    </Section></>;
}

const Gone = () => <Empty icon="pulse-outline" title="Nothing to show" text="This device is not read over SNMP." />;
const portState = (p: any) => (p.up ? bits(p.speed) || 'connected' : !p.enabled ? 'switched off' : p.down_since ? 'down since ' + ago(p.down_since) : 'not connected');

export function PortsScreen({ route, navigation }: ScreenProps<'Ports'>) {
  const { device } = route.params, { data: d, error, busy, reload } = useLoad<any>(devicePath(device)), [all, setAll] = useState(false);
  useRefresh(reload, false);
  useFocusEffect(useCallback(() => { void reload(); }, [reload]));
  const ports: any[] = d?.health?.ports || [], shown = all ? ports : ports.filter((p) => p.up || p.watched || p.down_since);
  return <Page loading={!d} error={error} busy={busy} onRefresh={() => void reload()}>{!d ? null : !d.health ? <Gone /> : <>
    <Text style={h.title} accessibilityRole="header">{d.label}</Text><Text style={h.muted}>{ports.filter((p) => p.up).length} of {ports.length} ports connected</Text>
    <View style={h.stack}>{shown.map((p) => <Row key={p.index} title={p.name} badge={p.up ? 'online' : p.down_since ? 'down' : 'offline'} sub={meta(p.alias, p.neighbours.length && 'leads to ' + p.neighbours.join(', '))}
      meta={meta(portState(p), p.up && p.in_bps !== null && `${bits(p.in_bps)} in, ${bits(p.out_bps)} out`, p.watched && 'watched')} onPress={() => navigation.push('Port', { device, index: p.index })} />)}</View>
    {shown.length < ports.length || all ? <Link title={all ? 'Show connected ports only' : `Show all ${ports.length} ports`} onPress={() => setAll(!all)} /> : null}
  </>}</Page>;
}

export function PortScreen({ route }: ScreenProps<'Port'>) {
  const { device, index } = route.params, { canWrite, session } = useMe(), act = useAction();
  const { data: d, error, busy, reload } = useLoad<any>(devicePath(device)), day = useLoad<any[]>(devicePath(device) + '/ports/' + index);
  useRefresh(useCallback(() => { void reload(); void day.reload(); }, [reload, day.reload]), false);
  const p = d?.health?.ports.find((x: any) => x.index === index);
  return <Page loading={!d} error={error} busy={busy} onRefresh={() => { void reload(); void day.reload(); }}>{!d ? null : !p ? <Empty title="This port is gone" /> : <>
    <View style={h.badges}><Badge value={p.up ? 'online' : p.down_since ? 'down' : 'offline'} /><Text style={h.muted}>{d.label}</Text></View>
    <Text style={h.title} accessibilityRole="header" selectable>{p.name}</Text>
    {act.error ? <View style={h.gap}><Notice text={act.error} /></View> : null}
    <Section title="Traffic">{p.in_bps === null && !(day.data || []).length ? <Text style={h.muted}>Traffic shows up after a few readings, two minutes apart.</Text> : <>
      <Bars title="Received" now={bits(p.in_bps)} rows={day.data || []} value={(r) => r.in} format={bits} /><Bars title="Sent" now={bits(p.out_bps)} rows={day.data || []} value={(r) => r.out} format={bits} /></>}</Section>
    <Section title="Details"><Facts items={[['State', p.up ? 'Connected' + (p.speed ? ' at ' + bits(p.speed) : '') : words(portState(p))], ['Called', p.alias], ['Leads to', p.neighbours.join(', ')], ['Devices seen through it', p.learned || null], ['Hardware address', p.mac], ['Errors since the last reading', p.errors || null]]} /></Section>
    {canWrite ? <View style={h.gap}><Button title={p.watched ? 'Stop watching' : 'Alert when it goes down'} kind="secondary" busy={act.busy === 'watch'} onPress={() => void act.run('watch', async () => { await call('POST', devicePath(device) + '/ports', { name: p.name, watched: !p.watched }); await reload(); })} />
      <Text style={h.muted}>{!p.watched && p.neighbours.length ? 'It leads to another network device, so it alerts anyway.' : 'The alert closes by itself when the port is back.'}</Text></View> : <Text style={h.readonly}>{session.demo ? 'The demo is read-only.' : 'Your account is read-only.'}</Text>}
  </>}</Page>;
}

export function CvesScreen({ route, navigation }: ScreenProps<'Cves'>) {
  const { device } = route.params, { canWrite } = useMe(), act = useAction();
  const { data: d, error, busy, reload } = useLoad<any>(devicePath(device)), [open, setOpen] = useState(''), [ask, setAsk] = useState<Ask | null>(null);
  const x = d?.health?.cve, waiting = ['queued', 'checking'].includes(x?.state);
  useRefresh(reload, waiting);
  const items: any[] = x?.items || [], live = items.filter((c) => !c.ignored), count = (f: (c: any) => boolean) => live.filter(f).length;
  const counts = [[count((c) => c.exploited), 'used by attackers'], [count((c) => c.severity === 'critical'), 'critical'], [count((c) => c.severity === 'high'), 'high']].filter(([k]) => k).map(([k, t]) => `${k} ${t}`).join(', ');
  return <Page loading={!d} error={error} busy={busy} onRefresh={() => void reload()}>{!d ? null : !x ? <Gone /> : <>
    <Text style={h.title} accessibilityRole="header">{d.label}</Text>
    <Text style={h.text}>{x.product ? 'Matched as ' + x.product_name + (x.given ? ', as entered by a person' : '') : `Not matched. ${x.why} This does not mean it has none.`}</Text>
    <Text style={h.muted} accessibilityLiveRegion="polite">{waiting ? 'Looking it up. This takes a minute or two.' : x.state === 'failed' ? 'The vulnerability database could not be reached. Try again later.' : x.state === 'unknown' && !x.outdated ? 'The vulnerability database does not know this product, so nothing can be said.'
      : x.product && x.at && x.outdated ? (live.length ? `${live.length} listed for another version, checked ${ago(x.at)}. ` : '') + 'This version has not been checked yet.' : x.product && x.at ? (live.length ? `${live.length}${x.partial ? ' or more' : ''} listed for this version${counts ? ': ' + counts : ''}. ` : 'None listed for this version. ') + 'Checked ' + ago(x.at) + '.' : x.product ? 'Not checked yet.' : ''}</Text>
    {act.error && !ask ? <View style={h.gap}><Notice text={act.error} /></View> : null}
    {canWrite ? <View style={h.gap}>{x.product ? <Button title={waiting ? 'Looking it up' : x.at ? 'Check again' : 'Check now'} busy={act.busy === 'check'} disabled={waiting || !!act.busy} onPress={() => void act.run('check', async () => { await call('POST', devicePath(device) + '/cves'); await reload(); })} /> : null}
      <Link title={x.product ? 'Wrong product?' : 'Enter its product'} disabled={!!act.busy} onPress={() => { act.setError(''); setAsk({ title: 'Which product is it?', text: 'Its name in the vulnerability database, like cpe:2.3:o:mikrotik:routeros:7.14.2. Leave it empty to go by what the device says.', confirm: 'Save', input: 'Product (CPE)', run: (v) => act.run('product', async () => { await call('PUT', devicePath(device) + '/product', { product: v }); await reload(); }) }); }} /></View> : null}
    {items.length ? <View style={h.stack}>{items.map((c) => <View key={c.id}><Row title={c.id} badge={c.ignored ? 'set_aside' : c.severity} stripe={c.ignored ? 'offline' : c.severity} hint={open === c.id ? 'Hide' : 'View'} sub={open === c.id ? null : c.description}
      meta={meta(c.score !== null && c.score.toFixed(1), c.exploited && 'used by attackers', !c.versioned ? 'listed for every version' : c.conditional && 'only with certain hardware or software')} onPress={() => setOpen(open === c.id ? '' : c.id)} />
      {open === c.id ? <Panel style={h.open}><Text style={h.text} selectable>{c.description}</Text>{c.published ? <Text style={h.muted}>Published {c.published}</Text> : null}
        <View style={h.links}><Link title="Details and fixes" onPress={() => void Linking.openURL('https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(c.id))} />
          {canWrite ? <Link title={c.ignored ? 'Bring back' : 'Does not apply'} disabled={!!act.busy} onPress={() => void act.run(c.id, async () => { await call('PATCH', devicePath(device) + '/cves/' + c.id, { ignored: !c.ignored }); await reload(); changed('reload'); })} /> : null}</View></Panel> : null}</View>)}</View> : null}
    <Text style={[h.muted, h.gap]}>Checking sends the product and version to the US National Vulnerability Database, nothing else. Matches go by version, so a feature you do not use can still be listed. This product uses the NVD API but is not endorsed or certified by the NVD.</Text>
    <Confirm ask={ask} busy={!!act.busy} error={act.error} onClose={() => setAsk(null)} />
  </>}</Page>;
}

const HOW: Record<string, string> = { reported: 'reported by the device', seen: 'alone on this port', shared: 'somewhere behind this port' };
const STATE: Record<string, string> = { down: C.red, new: C.amber, online: C.green, offline: C.muted, unknown: C.muted };
const trouble = (x: any) => x.state === 'down' || x.problems.length > 0 || !!x.cves?.exploited;

/** One device on the map, with the line that leads to it. The further right, the further from the router. */
function Node({ x, kids, folded, onFold, rails }: { x: any; kids: number; folded: boolean; onFold: () => void; rails: boolean[] }) {
  const nav = useNav(), l = x.link, color = l && !l.up ? C.red : C.muted, how = l?.how === 'reported' ? 'solid' : l?.how === 'seen' ? 'dashed' : 'dotted';
  const bad = x.problems[0] || (x.state === 'down' ? 'Down' : x.cves?.exploited ? 'Has vulnerabilities attackers use' : '');
  // Traffic of a port several devices share says nothing about one of them.
  const flows = l && l.up && l.how !== 'shared' && l.out_bps !== null, link = l ? meta(l.port, !l.up ? 'down' : flows ? `↓${bits(l.out_bps)} ↑${bits(l.in_bps)}` : l.how !== 'shared' && l.speed > 0 && bits(l.speed)) : '';
  const spoken = l ? [l.port && 'port ' + l.port, !l.up && 'connection down', flows && `${bits(l.out_bps)} to it, ${bits(l.in_bps)} from it`] : [];
  return <View style={h.node}>
    {rails.slice(0, -1).map((on, i) => <View key={i} style={[h.rail, on && { borderLeftWidth: 1, borderLeftColor: C.line }]} />)}
    {rails.length ? <View style={h.rail}><View style={[h.elbow, { borderColor: color, borderStyle: how as any }]} />{rails[rails.length - 1] ? <View style={h.down} /> : null}</View> : null}
    <Pressable style={({ pressed }) => [h.box, trouble(x) && { borderColor: C.red }, !x.device_id && { borderStyle: 'dashed' }, pressed && { opacity: 0.7 }]} disabled={!x.device_id} onPress={() => nav.push('Device', { id: x.device_id })}
      accessibilityRole={x.device_id ? 'button' : undefined} accessibilityLabel={[x.label, KINDS[x.kind], words(x.state), bad, l && HOW[l.how], ...spoken].filter(Boolean).join(', ')}>
      <View style={[h.dot, { backgroundColor: STATE[x.state] }]} /><View style={h.grow}><Text style={[h.name, !x.managed && { fontWeight: '500' }]} numberOfLines={1}>{x.label}</Text>
        {bad ? <Text style={[h.small, { color: C.red }]} numberOfLines={2}>{bad}</Text> : <Text style={h.small} numberOfLines={1}>{meta(x.ip !== x.label && x.ip, KINDS[x.kind]) || (x.device_id ? '' : 'Not scanned')}</Text>}
        {link ? <Text style={h.small} numberOfLines={2}>{link}</Text> : null}</View></Pressable>
    {kids ? <Pressable onPress={onFold} style={h.fold} accessibilityRole="button" accessibilityState={{ expanded: !folded }} accessibilityLabel={`${folded ? 'Show' : 'Hide'} the ${kids} behind ${x.label}`}><Text style={h.foldText}>{folded ? '+' + kids : '−'}</Text></Pressable> : null}
  </View>;
}

export function MapScreen({ route, navigation }: ScreenProps<'Map'>) {
  const { probe } = route.params, path = '/network/probes/' + encodeURIComponent(probe) + '/map', { data: m, error, busy, reload } = useLoad<any>(path, loadNetwork);
  const [folded, setFolded] = useState<Record<string, boolean>>({}), [all, setAll] = useState(false);
  useRefresh(reload, false);
  if (m === false) return <Page><Empty icon="map-outline" title="Your server needs an update" text="It does not have the network map yet." /></Page>;
  const kids: Record<string, any[]> = {};
  for (const x of m?.nodes || []) if (x.parent) (kids[x.parent] ||= []).push(x);
  const size = (id: string): number => (kids[id] || []).reduce((a, k) => a + 1 + size(k.id), 0);
  const out: React.ReactNode[] = [];
  const draw = (x: any, rails: boolean[]) => {
    out.push(<Node key={x.id} x={x} kids={size(x.id)} folded={!!folded[x.id]} rails={rails} onFold={() => setFolded({ ...folded, [x.id]: !folded[x.id] })} />);
    const below = folded[x.id] ? [] : kids[x.id] || [];
    // Beyond four levels it would run off a phone, so deeper ones stay at that indent.
    below.forEach((k, i) => draw(k, [...(rails.length >= 4 ? rails.slice(0, 3) : rails), i < below.length - 1]));
  };
  (m?.nodes || []).filter((x: any) => !x.parent).forEach((x: any) => draw(x, []));
  const name = (id: string) => m.nodes.find((x: any) => x.id === id)?.label || '', loose: any[] = m ? (all ? m.unplaced : m.unplaced.slice(0, 20)) : [];
  return <Page loading={!m} error={error} busy={busy} onRefresh={() => void reload()}>{m ? <>
    {m.nodes.length ? <>
      <View style={h.legend}>{(['reported', 'seen', 'shared'] as const).map((k) => <View key={k} style={h.key}><View style={{ width: 26, borderTopWidth: 2, borderColor: C.muted, borderStyle: k === 'reported' ? 'solid' : k === 'seen' ? 'dashed' : 'dotted' }} /><Text style={h.axis}>{words(HOW[k])}</Text></View>)}
        <View style={h.key}><View style={{ width: 26, borderTopWidth: 2, borderColor: C.red }} /><Text style={h.axis}>Connection is down</Text></View></View>
      <View>{out}</View>
      {m.mapped_at ? <Text style={h.muted}>Connections as of {when(m.mapped_at)}. They are read every half hour.</Text> : null}
      {m.loops.length ? <Section title="More connections">{m.loops.map((l: any) => <Text key={l.from + l.to} style={h.text}>{name(l.from)} to {name(l.to)}{l.port ? ', port ' + l.port : ''}{l.up ? '' : ', down'}</Text>)}</Section> : null}
    </> : null}
    {!m.managed ? <><Empty icon="map-outline" title="Nothing says yet how these are connected" text="Switches and routers know. Switch SNMP on in them and let the agent read it." />
      <Section title="Set it up"><Text style={h.text}>Add them to the agent's config file on its own machine, then restart the agent (version 1.3.0 or later):</Text>
        <Text style={h.code} selectable>{'"snmp": [\n  {"devices": ["192.168.1.2"],\n   "user": "siemless",\n   "auth": "sha256",\n   "auth_password": "…",\n   "priv_password": "…"}\n]'}</Text>
        <Text style={h.muted}>The agent only reads. The passwords stay in that file: the server never sees them, and nobody here can add a device.</Text></Section></> : null}
    {m.unplaced.length ? <Section title={(m.managed ? 'Place unknown' : 'On ' + m.networks.join(', ')) + ` (${m.unplaced.length + m.hidden})`}>
      {loose.map((x) => <Row key={x.id} title={x.label} badge={x.state} sub={meta(x.ip !== x.label && x.ip, KINDS[x.kind])} onPress={() => navigation.push('Device', { id: x.device_id })} />)}
      {m.unplaced.length > 20 ? <Link title={all ? 'Show fewer' : `Show all ${m.unplaced.length}`} onPress={() => setAll(!all)} /> : null}
      {all && m.hidden ? <Text style={h.muted}>{m.hidden} more are in the list.</Text> : null}</Section> : null}
  </> : null}</Page>;
}

const h = StyleSheet.create({
  muted: { color: C.muted, fontSize: 14, lineHeight: 20, marginTop: 4 }, text: { color: C.white, fontSize: 15, lineHeight: 22 }, readonly: { color: C.amber, fontSize: 14, marginTop: 18 }, gap: { marginTop: 16 }, stack: { marginTop: 18, gap: 10 }, grow: { flex: 1 },
  title: { fontSize: 24, lineHeight: 30, fontWeight: '800', color: C.white, marginTop: 8 }, badges: { flexDirection: 'row', alignItems: 'center', gap: 10, flexWrap: 'wrap' }, links: { flexDirection: 'row', justifyContent: 'space-around', flexWrap: 'wrap', marginTop: 8 }, open: { padding: 14, borderTopWidth: 0 },
  chart: { padding: 16 }, line: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'baseline', gap: 10 }, label: { color: C.muted, fontSize: 14 }, now: { color: C.white, fontSize: 17, fontWeight: '800' }, axis: { fontFamily: MONO, color: C.muted, fontSize: 11 },
  bars: { flexDirection: 'row', height: 56, gap: 2, marginTop: 12, marginBottom: 6, borderBottomWidth: 1, borderBottomColor: C.line }, slot: { flex: 1, justifyContent: 'flex-end' }, bar: { backgroundColor: C.cyan, borderTopLeftRadius: 2, borderTopRightRadius: 2 },
  code: { fontFamily: MONO, color: C.yellow, fontSize: 13, padding: 12, borderWidth: 1, borderColor: C.line, backgroundColor: '#05060F' },
  legend: { gap: 6, marginBottom: 16 }, key: { flexDirection: 'row', alignItems: 'center', gap: 10 },
  node: { flexDirection: 'row', alignItems: 'stretch', minHeight: 60 }, rail: { width: 20 }, elbow: { position: 'absolute', left: 0, top: 0, width: 20, height: 30, borderLeftWidth: 2, borderBottomWidth: 2 }, down: { position: 'absolute', left: 0, top: 30, bottom: 0, borderLeftWidth: 1, borderLeftColor: C.line },
  box: { flex: 1, flexDirection: 'row', alignItems: 'center', gap: 10, marginVertical: 4, paddingHorizontal: 12, paddingVertical: 8, borderWidth: 1, borderColor: C.line, backgroundColor: C.panel }, dot: { width: 9, height: 9, borderRadius: 5 }, name: { color: C.white, fontSize: 15, fontWeight: '800' }, small: { fontFamily: MONO, color: C.muted, fontSize: 11, marginTop: 2 },
  fold: { width: 44, alignItems: 'center', justifyContent: 'center' }, foldText: { fontFamily: MONO, color: C.cyan, fontSize: 15 },
});
