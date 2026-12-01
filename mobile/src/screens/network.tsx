import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import { useFocusEffect } from '@react-navigation/native';
import { call, changed, get, useAction, useLoad, useMe } from '../data';
import { grouped, sum } from '../lan';
import { ScreenProps, useNav } from '../nav';
import { ago, C, MONO, when, words } from '../theme';
import { Ask, Badge, Button, Chips, Confirm, Empty, Facts, Field, Link, Loading, Notice, Page, Panel, Row, Section } from '../ui';
import { HealthSections, KINDS, loadNetwork, meta, scanning, useRefresh } from './health';
import { Feed, Plain, SearchBox } from './lists';
import { ConfigRow } from './traffic';

type Show = 'all' | 'new' | 'down' | 'watched' | 'risky' | 'problems';
const state = (d: any) => (d.down_since ? 'down' : !d.known ? 'new' : d.online ? 'online' : 'offline');
const span = (o: any) => { const m = Math.max(1, Math.round((+new Date(o.end) - +new Date(o.start)) / 60000)); return m < 120 ? m + ' min' : Math.round(m / 60) + ' h'; };

const Old = () => <Empty icon="git-network-outline" title="Your server needs an update" text="It does not have the network section yet." />;

function Probe({ p, onScan, busy }: { p: any; onScan: (cidr: string) => void; busy: boolean }) {
  const nav = useNav(), { canWrite } = useMe(), color = !p.online ? C.red : p.internet_up === false ? C.amber : C.green, one = p.networks.length === 1;
  const line = scanning(p) ? (p.scan.status === 'queued' ? 'Waiting for the agent to start the scan' : `Scanning, ${p.scan.scanned} of ${p.scan.total} addresses`) : p.scan ? (p.scan.status === 'failed' ? 'Last scan failed ' : 'Scanned ') + ago(p.scan.finished_at) : 'Not scanned yet';
  const net = !p.online ? 'Last seen ' + ago(p.last_seen) : p.isolated ? 'Isolated' : p.internet_up === false ? 'Internet is down' : p.internet_up ? 'Internet ' + Math.round(p.internet_latency_ms) + ' ms' : 'Online';
  return <Panel color={color} style={n.probe}>
    <Pressable onPress={() => nav.push('Probe', { id: p.id })} style={({ pressed }) => pressed && { opacity: 0.7 }} accessibilityRole="button" accessibilityLabel={`Probe ${p.hostname}, ${net}. ${line}`}>
      <View style={n.line}><Text style={n.host} numberOfLines={1}>{p.hostname}</Text><Text style={[n.state, { color }]}>{net}</Text></View>
      <Text style={n.mono}>{p.networks.join(', ') || 'No networks in reach: away from its router, or none in its config'}</Text>
      <Text style={n.muted}>{line}</Text></Pressable>
    {canWrite && p.networks.length ? <View style={n.pair}>
      <View style={n.half}><Button title="Scan now" busy={busy} disabled={!p.online || p.isolated || scanning(p)} onPress={() => (one ? onScan(p.networks[0]) : nav.push('Probe', { id: p.id }))} /></View>
      <View style={n.half}><Button title="Tools" kind="secondary" disabled={!p.online || p.isolated} onPress={() => nav.push('NetworkTools', { probe: p.id })} /></View></View> : null}
    {p.snmp !== undefined ? <View style={n.pair2}><View style={n.half}><Button title="Map" kind="secondary" onPress={() => nav.push('Map', { probe: p.id })} /></View>
      {p.flows !== undefined ? <View style={n.half}><Button title="Traffic" kind="secondary" onPress={() => nav.push('Traffic', { probe: p.id })} /></View> : null}</View> : null}
  </Panel>;
}

export function NetworkScreen() {
  const nav = useNav(), { session, canWrite } = useMe(), act = useAction(), { data: d, error, reload } = useLoad<any>('/network', loadNetwork);
  const [show, setShow] = useState<Show>('all'), [search, setSearch] = useState(''), [ask, setAsk] = useState<Ask | null>(null);
  const probes: any[] = d?.probes || [], busy = probes.some(scanning), was = useRef(false);
  useRefresh(reload, busy);
  useEffect(() => { if (was.current && !busy) changed('reload'); was.current = busy; }, [busy]); // the list, once a scan ends
  useFocusEffect(useCallback(() => { void reload(); }, [reload]));
  const counts = d ? JSON.stringify(d.summary) : '', had = useRef('');
  useEffect(() => { if (had.current && counts && had.current !== counts) changed('reload'); if (counts) had.current = counts; }, [counts]); // something appeared, went down or came back
  if (d === false) return <Plain><Old /></Plain>;
  if (!d) return <Plain>{error ? <Pressable style={n.pad} onPress={() => void reload()} accessibilityRole="button" accessibilityLabel={error + ' Try again'}><Notice text={error + ' Tap to try again.'} /></Pressable> : <Loading />}</Plain>;
  // An older server has neither. The demo has nothing to show in them.
  const more = d.computers !== undefined && (!session.demo || d.computers || d.apps) ? <View style={n.pair2}><View style={n.half}><Button title="Computers" kind="secondary" onPress={() => nav.push('Computers')} /></View><View style={n.half}><Button title="Apps" kind="secondary" onPress={() => nav.push('CloudApps')} /></View></View> : null;
  const phone = <Button title="Scan with this phone" kind="secondary" onPress={() => nav.push('PhoneScan')} />;
  if (!probes.length) return <Page onRefresh={() => void reload()}>{phone}{more}<Setup demo={!!session.demo} /></Page>;
  const s = d.summary, q = [show === 'all' ? '' : 'show=' + show, search ? 'search=' + encodeURIComponent(search) : ''].filter(Boolean).join('&');
  const scan = (p: any, cidr: string) => act.run('scan' + p.id, async () => { await call('POST', '/network/scans', { endpoint_id: p.id, cidr }); await reload(); });
  const top = <View style={n.top}>
    {act.error && !ask ? <Notice text={act.error} /> : null}{error ? <Notice text={error} /> : null}
    {probes.map((p) => <Probe key={p.id} p={p} busy={act.busy === 'scan' + p.id} onScan={(c) => void scan(p, c)} />)}
    {phone}{more}
    {canWrite && show === 'new' && s.new > 0 && !search ? <Button title="Mark all as known" kind="secondary" disabled={!!act.busy} onPress={() => { act.setError(''); setAsk({ title: 'Mark every new device as known?', text: 'Do this only if you recognize all ' + s.new + '. You can change each one later.', confirm: 'Mark as known', run: () => act.run('known', async () => {
      for (;;) { // the list comes in pages, and marking shortens it
        const page = await get('/network/devices?show=new&page_size=200');
        if (!page.items.length) break;
        const r = await call('POST', '/network/devices/known', { ids: page.items.map((x: any) => x.id) });
        if (!r.marked) break;
      }
      changed('reload'); await reload();
    }) }); }} /> : null}
    {!canWrite ? <Text style={n.readonly}>{session.demo ? 'The demo is read-only.' : 'Your account is read-only.'}</Text> : null}
  </View>;
  return <Plain><Feed path={'/network/devices' + (q ? '?' + q : '')} top={top}
    header={<View><SearchBox placeholder="Search name, address or MAC" onSearch={setSearch} /><Chips label="Show" value={show} onChange={setShow} options={[['all', 'All ' + s.devices], ['new', 'New ' + s.new], ['down', 'Down ' + s.down], ['watched', 'Watched ' + s.watched], ['problems', 'Problems'], ['risky', 'Risky ports']]} /></View>}
    render={(r) => <Row title={r.label} badge={state(r)} stripe={r.health?.problems.length || r.health?.cves?.exploited ? 'down' : undefined} sub={meta(r.label !== r.ip_address && r.ip_address, KINDS[r.kind], r.vendor, r.ports.length && r.ports.length + (r.ports.length === 1 ? ' open port' : ' open ports'))}
      meta={meta(r.health?.problems[0], r.health?.cves?.exploited > 0 && 'vulnerabilities in use', r.watched && 'watched', r.down_since ? 'down since ' + ago(r.down_since) : 'seen ' + ago(r.last_seen))} onPress={() => nav.push('Device', { id: r.id })} />}
    empty={show === 'all' && !search ? <Empty icon="git-network-outline" title="No devices yet" text="They appear here when the first scan ends." /> : <Empty icon="checkmark-done-outline" title="Nothing here" text="No device matches." />} />
    <Confirm ask={ask} busy={!!act.busy} error={act.error} onClose={() => setAsk(null)} /></Plain>;
}

function Setup({ demo }: { demo: boolean }) {
  const steps = ['Pick a computer on your network that stays on: Linux, Windows or a 64-bit Raspberry Pi.', 'Install the SiemLess agent on it, version 1.2.0 or later.', 'Add your network to its config file, then restart the agent:'];
  return <><View><Empty icon="git-network-outline" title="See what is on your network" text="An agent on your network finds its devices, tells you about new ones and watches the ones you choose." /></View>
    {demo ? <Text style={n.readonly}>The demo server has no network of its own to show.</Text> : <Section title="Set it up">
      {steps.map((t, i) => <View key={t} style={n.step}><Text style={n.number}>{i + 1}</Text><Text style={n.text}>{t}</Text></View>)}
      <Text style={n.code} selectable>{'"networks": ["192.168.1.0/24"]'}</Text>
      <Text style={n.muted}>The agent only ever looks at the networks in that file. Nothing here, and nobody on the server, can add one.</Text></Section>}</>;
}

/** A day of checks, half an hour per bar. */
function Day({ rows, label }: { rows: any[]; label: string }) {
  if (!rows?.length) return <Text style={n.muted}>No checks yet. They run every minute.</Text>;
  const cells = Array.from({ length: 48 }, () => ({ ok: 0, failed: 0 })), end = Date.now();
  let ok = 0, failed = 0;
  for (const r of rows) { const i = 47 - Math.floor((end - +new Date(r.at)) / 1800e3); if (i >= 0 && i < 48) { cells[i].ok += r.ok; cells[i].failed += r.failed; } ok += r.ok; failed += r.failed; }
  const up = ok + failed ? Math.floor((ok / (ok + failed)) * 1000) / 10 : 0, timed = rows.filter((r) => r.ms != null), avg = timed.reduce((a, r) => a + r.ms, 0) / (timed.length || 1);
  const text = `${label} ${up}% of checks in the last 24 hours` + (avg ? ', answers in ' + (avg < 10 ? avg.toFixed(1) : Math.round(avg)) + ' ms' : '');
  return <Panel style={n.day}><View accessible accessibilityLabel={text}><Text style={n.text}>{text}</Text>
    <View style={n.cells}>{cells.map((c, i) => <View key={i} style={[n.cell, { backgroundColor: !c.ok && !c.failed ? '#1A2438' : !c.failed ? C.green : c.ok ? C.amber : C.red }]} />)}</View>
    <View style={n.line}><Text style={n.axis}>24 h ago</Text><Text style={n.axis}>Now</Text></View></View></Panel>;
}

export function DeviceScreen({ route, navigation }: ScreenProps<'Device'>) {
  const id = route.params.id, path = '/network/devices/' + encodeURIComponent(id), { session, canWrite } = useMe(), act = useAction();
  const { data: d, setData, error, busy, reload } = useLoad<any>(path);
  const [ask, setAsk] = useState<Ask | null>(null);
  useRefresh(reload, ['queued', 'checking'].includes(d?.health?.cve?.state) || d?.inspection?.status === 'waiting');
  useFocusEffect(useCallback(() => { void reload(); }, [reload]));
  useEffect(() => { if (d) { const { health, config, inspection, ...rest } = d; changed({ id, patch: rest }); } }, [d, id]); // the list behind this screen
  const patch = (name: string, body: any) => act.run(name, async () => { const r = await call('PATCH', path, body); setData((old: any) => ({ ...old, ...r })); changed({ id, patch: r }); });
  const open = (a: Ask) => { act.setError(''); setAsk(a); };
  return <Page loading={!d} error={error} busy={busy} onRefresh={() => void reload()}>{d ? <>
    <View style={n.badges}><Badge value={state(d)} />{KINDS[d.kind] ? <Text style={n.muted}>Looks like: {KINDS[d.kind]}</Text> : null}</View>
    <Text style={n.title} selectable accessibilityRole="header">{d.label}</Text>
    {d.down_since ? <Text style={[n.muted, { color: C.red }]}>Down since {when(d.down_since)}</Text> : null}
    {act.error && !ask ? <View style={{ marginTop: 14 }}><Notice text={act.error} /></View> : null}
    {d.risks.map((r: any) => <View key={r.port} style={{ marginTop: 14 }}><Notice text={'Port ' + r.port + ': ' + r.why} /></View>)}
    {canWrite ? <View style={n.actions}>
      {!d.known ? <Button title="I know this device" busy={act.busy === 'known'} disabled={!!act.busy} onPress={() => void patch('known', { known: true })} /> : null}
      <Button title={d.watched ? 'Stop watching' : 'Watch this device'} kind="secondary" busy={act.busy === 'watch'} disabled={!!act.busy} onPress={() => void patch('watch', { watched: !d.watched })} />
      <Text style={n.muted}>{d.watched ? 'Checked every minute. Three failed checks in a row raise an alert, which closes by itself when it is back.' : 'Watching checks it every minute and alerts you when it goes down.'}</Text>
      <View style={n.links}><Link title="Rename" disabled={!!act.busy} onPress={() => open({ title: 'Rename this device', text: 'Leave it empty to go back to the name it reports.', confirm: 'Rename', input: 'Name', run: (v) => patch('name', { name: v }) })} />
        <Link title="Tools" onPress={() => navigation.push('NetworkTools', { probe: d.endpoint_id, target: d.ip_address })} />
        {d.known ? <Link title="Mark as new" disabled={!!act.busy} onPress={() => void patch('known', { known: false })} /> : null}
        <Link title="Forget" color={C.red} disabled={!!act.busy} onPress={() => open({ title: 'Forget this device?', text: 'Its name and history are deleted, which cannot be undone. If it is still there, the next scan finds it as a new device.', confirm: 'Forget', danger: true, run: async () => { const ok = await act.run('forget', async () => { await call('DELETE', path); changed('reload'); }); if (ok) navigation.goBack(); return ok; } })} /></View>
    </View> : <Text style={n.readonly}>{session.demo ? 'The demo is read-only.' : 'Your account is read-only.'}</Text>}
    <Inspection d={d} act={act} path={path} reload={reload} />
    <HealthSections d={d} />
    <ConfigRow d={d} />
    {d.watched && canWrite && d.ports.length ? <Section title="What to watch"><View style={n.bleed}><Chips label="What to watch" value={String(d.watch_port || 0)} onChange={(v) => void patch('port', { watch_port: Number(v) })}
      options={[['0', 'The device'], ...d.ports.map((p: any) => [String(p.port), 'Port ' + p.port + (p.service ? ', ' + p.service : '')] as const)]} /></View></Section> : null}
    {d.watched || d.history.length ? <Section title="Checks"><Day rows={d.history} label="Up" /></Section> : null}
    <Section title="Details"><Facts items={[['Address', d.ip_address], ['Hardware address', d.mac_address && d.mac_address + (d.private_mac ? ' (private, made up by the device)' : '')], ['Maker of its network part', d.vendor], ['Name it reports', d.hostname], ['First seen', when(d.first_seen)], ['Last seen', when(d.last_seen)], ['Found by', d.probe]]} /></Section>
    <Section title={'Open ports (' + d.ports.length + ')'}>{d.ports.length ? <Facts items={d.ports.map((p: any): [string, any] => ['Port ' + p.port, p.service || 'Unknown service'])} /> : <Text style={n.muted}>None of the ports that were tried are open.</Text>}</Section>
    {d.asset ? <Section title="Asset"><Row title={d.asset.hostname} meta={meta('same name', d.asset.cve_count > 0 && d.asset.cve_count + ' vulnerabilities')} onPress={() => navigation.push('Asset', { id: d.asset.id })} /></Section> : null}
    {d.alerts.length ? <Section title="Alerts">{d.alerts.map((a: any) => <Row key={a.id} title={a.title} badge={a.severity} meta={meta(words(a.status), ago(a.created_at))} onPress={() => navigation.push('Alert', { id: a.id })} />)}</Section> : null}
    <Confirm ask={ask} busy={!!act.busy} error={act.error} onClose={() => setAsk(null)} />
  </> : null}</Page>;
}

/** Everything the device told the agent. An older server does not have it. */
function Inspection({ d, act, path, reload }: { d: any; act: ReturnType<typeof useAction>; path: string; reload: () => Promise<void> | void }) {
  const { canWrite } = useMe(), i = d.inspection, s = i?.facts?.length ? sum(i.facts) : null, [all, setAll] = useState(false);
  if (d.inspect === undefined || (!d.inspect && !i)) return null;
  const ask = (every: boolean) => void act.run('inspect', async () => { await call('POST', path + '/inspect', { every }); await reload(); });
  const waiting = i?.status === 'waiting', off = !!act.busy || waiting || !d.probe_online;
  return <Section title="What it says about itself">
    {i?.done_at ? <><Facts items={[['Name', s?.name], ['Says it is', s?.what], ['System', s?.system], ['Open ports', i.ports.join(', ') || 'None of those tried'], ['Asked', when(i.done_at) + (i.every ? ', every port' : '')]]} />
      {i.facts.length ? <Link title={all ? 'Hide the details' : 'Show all ' + i.facts.length + ' details'} onPress={() => setAll(!all)} /> : <Text style={n.muted}>It told nothing. Phones and computers with a firewall often answer no questions.</Text>}
      {all ? grouped(i.facts).map(([name, f]) => <View key={name} style={{ marginTop: 14 }}><Text style={n.mono}>{name}</Text><Facts items={f.map((x): [string, any] => [x.label, x.value])} /></View>) : null}</> : null}
    {i?.status === 'failed' ? <View style={{ marginTop: 10 }}><Notice text={words(i.error || 'The last try failed.')} /></View> : null}
    {waiting ? <Text style={n.muted} accessibilityLiveRegion="polite">{i.every ? 'Asking it, on every port. This takes up to ten minutes.' : 'Asking it. This takes about a minute.'}</Text> : null}
    {canWrite && d.inspect ? <View style={n.actions}><Button title={i?.done_at ? 'Inspect again' : 'Inspect this device'} kind="secondary" busy={act.busy === 'inspect' || waiting} disabled={off} onPress={() => ask(false)} />
      <Link title="Inspect every port" disabled={off} onPress={() => ask(true)} /><Text style={n.muted}>The agent reads what the device tells anybody. No passwords are tried, and a device can claim anything.</Text></View> : null}
  </Section>;
}

const EVERY = [['1', 'Every hour'], ['6', 'Every 6 hours'], ['24', 'Once a day'], ['0', 'Off']] as const;
export function ProbeScreen({ route, navigation }: ScreenProps<'Probe'>) {
  const id = route.params.id, { canWrite } = useMe(), act = useAction();
  const { data, setData, error, busy, reload } = useLoad<any>('/network', loadNetwork), day = useLoad<any[]>('/network/probes/' + encodeURIComponent(id) + '/history'), scans = useLoad<any[]>('/network/scans?limit=50');
  const p = data?.probes?.find((x: any) => x.id === id), gone = data && !p, was = useRef(false), live = scanning(p);
  useRefresh(reload, live);
  useEffect(() => { if (was.current !== live) void scans.reload(); was.current = live; }, [live, scans.reload]);
  const patch = (name: string, body: any) => act.run(name, async () => { const r = await call('PATCH', '/network/probes/' + id, body); setData((old: any) => ({ ...old, probes: old.probes.map((x: any) => (x.id === id ? { ...x, ...r } : x)) })); });
  if (data === false || gone) return <Page>{gone ? <Empty title="This probe is gone" /> : <Old />}</Page>;
  const mine = (scans.data || []).filter((x) => x.endpoint_id === id).slice(0, 8);
  return <Page loading={!p} error={error} busy={busy} onRefresh={() => { void reload(); void day.reload(); void scans.reload(); }}>{p ? <>
    <View style={n.badges}><Badge value={p.online ? 'online' : 'offline'} />{p.isolated ? <Badge value="isolated" /> : null}</View>
    <Text style={n.title} accessibilityRole="header" selectable>{p.hostname}</Text>
    {act.error ? <View style={{ marginTop: 14 }}><Notice text={act.error} /></View> : null}
    <Section title="Networks">{p.networks.map((c: string) => <Panel key={c} style={n.net}><Text style={[n.mono, n.grow]} selectable>{c}</Text>
      {canWrite ? <Link title={act.busy === c ? 'Asking' : 'Scan now'} disabled={!!act.busy || !p.online || p.isolated || live} onPress={() => void act.run(c, async () => { await call('POST', '/network/scans', { endpoint_id: id, cidr: c }); await reload(); })} /> : null}</Panel>)}
      <Text style={n.muted}>Set in the agent's own config file. They cannot be changed from here.</Text></Section>
    {canWrite ? <><Section title="Scan by itself"><View style={n.bleed}><Chips label="Scan by itself" value={String(p.scan_interval_hours) as (typeof EVERY)[number][0]} onChange={(v) => void patch('every', { scan_interval_hours: Number(v) })} options={EVERY} /></View></Section>
      <Section title="Alert about new devices"><View style={n.bleed}><Chips label="Alert about new devices" value={p.alert_new ? 'on' : 'off'} onChange={(v) => void patch('new', { alert_new: v === 'on' })} options={[['on', 'On'], ['off', 'Off']]} /></View></Section>
      {p.snmp ? <Section title="Look for known vulnerabilities daily"><View style={n.bleed}><Chips label="Look for known vulnerabilities daily" value={p.cve_daily ? 'on' : 'off'} onChange={(v) => void patch('cve', { cve_daily: v === 'on' })} options={[['on', 'On'], ['off', 'Off']]} /></View><Text style={n.muted}>Sends the product and version of devices read over SNMP to the US National Vulnerability Database.</Text></Section> : null}</> : null}
    <Section title="Internet connection"><Day rows={day.data || []} label="Worked in" />{p.outages.length ? <Facts items={p.outages.slice(0, 10).map((o: any, i: number): [string, any] => [when(o.start) + (i ? '' : ', the last outage'), 'Down for ' + span(o)])} /> : null}</Section>
    {mine.length ? <Section title="Scans">{mine.map((x) => <Row key={x.id} title={x.cidr} badge={x.status} sub={x.error || (x.status === 'completed' ? x.devices + (x.devices === 1 ? ' device' : ' devices') : null)} meta={meta(ago(x.created_at), x.created_by === 'schedule' ? 'by itself' : x.created_by)} />)}</Section> : null}
    {p.snmp !== undefined ? <View style={{ marginTop: 26 }}><Button title="Map" kind="secondary" onPress={() => navigation.push('Map', { probe: id })} /></View> : null}
    {p.flows !== undefined ? <View style={{ marginTop: 10 }}><Button title="Traffic" kind="secondary" onPress={() => navigation.push('Traffic', { probe: id })} /></View> : null}
    {canWrite ? <View style={{ marginTop: 10 }}><Button title="Tools" kind="secondary" disabled={!p.online || p.isolated} onPress={() => navigation.push('NetworkTools', { probe: id })} /></View> : null}
  </> : null}</Page>;
}

type Tool = 'ping' | 'dns' | 'port';
const COMMON = '22, 80, 443, 445, 3389';
export function NetworkToolsScreen({ route }: ScreenProps<'NetworkTools'>) {
  const { probe, target: first } = route.params, { canWrite } = useMe(), act = useAction();
  const [tool, setTool] = useState<Tool>('ping'), [target, setTarget] = useState(first || ''), [ports, setPorts] = useState(COMMON), [r, setR] = useState<any>(null), [bad, setBad] = useState('');
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  const pick = (t: Tool) => { setTool(t); setR(null); act.setError(''); setBad(''); };
  const run = () => {
    const list = ports.split(/[\s,]+/).filter(Boolean).map(Number);
    if (!/^[A-Za-z0-9_][A-Za-z0-9_.:-]*$/.test(target.trim())) return setBad('Enter an address or a name.');
    if (tool === 'port' && (!list.length || list.length > 32 || list.some((p) => !Number.isInteger(p) || p < 1 || p > 65535))) return setBad('Enter 1 to 32 ports between 1 and 65535.');
    setBad(''); setR(null);
    void act.run('run', async () => {
      let x = await call('POST', '/network/tools', { endpoint_id: probe, tool, target: target.trim(), ports: tool === 'port' ? list : [] });
      while (alive.current && !['done', 'failed'].includes(x.status)) { await new Promise((ok) => setTimeout(ok, 1500)); if (alive.current) x = await get('/network/tools/' + x.id); }
      if (alive.current) setR(x);
    });
  };
  if (!canWrite) return <Page><Empty icon="build-outline" title="Read-only" text="Tools need an analyst account." /></Page>;
  const busy = act.busy === 'run', x = r?.result;
  return <Page>
    <View style={n.bleed}><Chips label="Tool" value={tool} onChange={pick} options={[['ping', 'Ping'], ['port', 'Ports'], ['dns', 'DNS']]} /></View>
    <Text style={[n.muted, { marginBottom: 16 }]}>{tool === 'ping' ? 'Sends four pings from the agent.' : tool === 'port' ? 'Tries TCP ports from the agent.' : "Looks a name or an address up with the agent's DNS."}{tool === 'dns' ? '' : ' Only devices on its networks can be reached.'}</Text>
    <Field label="Address or name" value={target} onChangeText={setTarget} placeholder="192.168.1.1" keyboardType="url" maxLength={253} returnKeyType="go" onSubmitEditing={run} error={bad && !/ports/.test(bad) ? bad : undefined} />
    {tool === 'port' ? <Field label="Ports" value={ports} onChangeText={setPorts} keyboardType="numbers-and-punctuation" maxLength={200} error={/ports/.test(bad) ? bad : undefined} /> : null}
    <Button title={busy ? 'Running' : 'Run'} busy={busy} onPress={run} />
    {busy ? <Text style={[n.muted, { marginTop: 12 }]} accessibilityLiveRegion="polite">Waiting for the agent. This takes up to half a minute.</Text> : null}
    {act.error ? <View style={{ marginTop: 16 }}><Notice text={act.error} /></View> : null}
    {r && r.status === 'failed' ? <View style={{ marginTop: 16 }}><Notice text={words(r.error)} /></View> : null}
    {x && r.tool === 'ping' ? <Section title="Result"><Facts items={[['Answers', `${x.received} of ${x.sent}`], ['Address', x.address], ['Times', (x.ms || []).map((t: number) => t.toFixed(1) + ' ms').join(', ')]]} />{!x.received ? <Text style={n.muted}>No answer. Some devices ignore pings.</Text> : null}</Section> : null}
    {x && r.tool === 'port' ? <Section title={'Result for ' + x.address}><Facts items={Object.entries(x.ports || {}).sort((a, b) => Number(a[0]) - Number(b[0])).map(([p, s]): [string, any] => ['Port ' + p, words(String(s))])} /></Section> : null}
    {x && r.tool === 'dns' ? <Section title="Result"><Facts items={(x.addresses || x.names || []).map((v: string, i: number): [string, any] => [(x.addresses ? 'Address ' : 'Name ') + (i + 1), v])} /></Section> : null}
  </Page>;
}

const n = StyleSheet.create({
  pad: { paddingHorizontal: 18 }, top: { gap: 12, marginBottom: 12 }, probe: { padding: 16 }, line: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', gap: 10 }, host: { flex: 1, color: C.white, fontSize: 17, fontWeight: '800' },
  state: { fontFamily: MONO, fontSize: 12 }, mono: { fontFamily: MONO, color: C.white, fontSize: 13, marginTop: 6 }, muted: { color: C.muted, fontSize: 14, lineHeight: 20, marginTop: 4 }, pair: { flexDirection: 'row', gap: 10, marginTop: 14 }, half: { flex: 1 }, pair2: { flexDirection: 'row', gap: 10, marginTop: 10 }, grow: { flex: 1, marginTop: 0 },
  readonly: { color: C.amber, fontSize: 14 }, step: { flexDirection: 'row', gap: 12 }, number: { fontFamily: MONO, color: C.pink, fontSize: 15, lineHeight: 22 }, text: { flex: 1, color: C.white, fontSize: 15, lineHeight: 22 }, code: { fontFamily: MONO, color: C.yellow, fontSize: 13, padding: 12, borderWidth: 1, borderColor: C.line, backgroundColor: '#05060F' },
  day: { padding: 16 }, cells: { flexDirection: 'row', gap: 1, height: 26, marginTop: 12, marginBottom: 6 }, cell: { flex: 1 }, axis: { fontFamily: MONO, color: C.muted, fontSize: 11 },
  badges: { flexDirection: 'row', alignItems: 'center', gap: 10, flexWrap: 'wrap' }, title: { fontSize: 24, lineHeight: 30, fontWeight: '800', color: C.white, marginTop: 14 }, actions: { marginTop: 18, gap: 10 }, links: { flexDirection: 'row', justifyContent: 'space-around', flexWrap: 'wrap' },
  bleed: { marginHorizontal: -18 }, net: { flexDirection: 'row', alignItems: 'center', paddingLeft: 16, paddingRight: 8, minHeight: 54 },
});
