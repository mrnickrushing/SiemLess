import React, { useCallback, useState } from 'react';
import { StyleSheet, Text, View } from 'react-native';
import { useFocusEffect } from '@react-navigation/native';
import { call, useAction, useLoad, useMe } from '../data';
import { ScreenProps } from '../nav';
import { ago, C, MONO, when, words } from '../theme';
import { Badge, Button, Chips, Empty, Facts, Link, Notice, Page, Panel, Row, Section } from '../ui';
import { Bars, bits, bytes, days, loadNetwork, meta, percent, useRefresh } from './health';
import { volume } from './traffic';

const RANGES = [['24', '24 hours'], ['168', '7 days']] as const;
const ms = (n: number) => (n < 10 ? n.toFixed(1) : Math.round(n)) + ' ms';
const speed = (n: number) => bits(n * 1e6);
const Old = ({ what }: { what: string }) => <Page><Empty icon="cloud-upload-outline" title="Your server needs an update" text={`It does not have ${what} yet.`} /></Page>;

function useFresh(path: string | null) {
  const l = useLoad<any>(path, loadNetwork), { reload } = l;
  useRefresh(reload, false);
  useFocusEffect(useCallback(() => { void reload(); }, [reload]));
  return l;
}

// ---------------------------------------------------------------------------

const health = (c: any) => (c.problems.length ? 'problem' : c.isolated ? 'isolated' : c.stale ? 'offline' : 'online');

function ComputerSetup({ demo }: { demo: boolean }) {
  return <><Empty icon="desktop-outline" title="See how your computers are doing" text="The agent can report load, memory, disks, services, Wi-Fi and how well the computer reaches the internet, every two minutes." />
    {demo ? <Text style={s.readonly}>The demo server has no computers of its own to show.</Text> : <Section title="Set it up"><Text style={s.text}>Add this to the agent's config file on each computer, then restart the agent (version 1.5.0 or later):</Text>
      <Text style={s.code} selectable>{'"computer": {\n  "always_on": true,\n  "services": ["nginx"],\n  "processes": true,\n  "wifi": true\n}'}</Text>
      <Text style={s.muted}>Leave out what you do not want reported. "always_on" is for servers: it alerts you when one restarts or stops reporting. Nothing here can change what an agent reports, or anything on the computer.</Text></Section>}</>;
}

export function ComputersScreen({ navigation }: ScreenProps<'Computers'>) {
  const { session, canWrite } = useMe(), { data: d, error, busy, reload } = useFresh('/network/computers');
  const { data: far } = useFresh(canWrite ? '/remote' : null);
  if (d === false) return <Old what="computers" />;
  const bad = d?.filter((c: any) => c.problems.length).length;
  return <Page loading={!d} error={error} busy={busy} onRefresh={() => void reload()}>{!d ? null : <>
    {far && (far.computers.length || far.uses.length) ? <View style={s.stack}><Button title="Remote control" kind="secondary" onPress={() => navigation.push('Remote')} /></View> : null}
    {!d.length ? <ComputerSetup demo={!!session.demo} /> : <>
    <Text style={s.muted} accessibilityLiveRegion="polite">{bad ? `${bad} of ${d.length} ${bad === 1 ? 'has' : 'have'} a problem` : d.length === 1 ? '1 computer, no problems' : `${d.length} computers, no problems`}</Text>
    <View style={s.stack}>{d.map((c: any) => <Row key={c.id} title={c.hostname || 'Computer'} badge={health(c)} stripe={c.problems.length ? 'down' : c.stale ? 'offline' : 'online'} sub={c.problems.length ? c.problems.slice(0, 2).join(', ') + (c.problems.length > 2 ? ` and ${c.problems.length - 2} more` : '') : c.os}
      meta={c.stale ? 'last report ' + ago(c.reported_at) : meta(c.cpu !== null && 'cpu ' + percent(c.cpu), c.mem !== null && 'memory ' + percent(c.mem), c.disk !== null && 'disk ' + percent(c.disk), c.wifi && 'signal ' + percent(c.wifi.signal))} onPress={() => navigation.push('Computer', { id: c.id })} />)}</View></>}</>}</Page>;
}

const SERVICES: Record<string, [string, string]> = { running: ['Running', C.green], stopped: ['Stopped', C.red], changing: ['Starting or stopping', C.amber], missing: ['Not installed', C.red], unknown: ['Could not be read', C.muted] };

export function ComputerScreen({ route, navigation }: ScreenProps<'Computer'>) {
  const { canWrite } = useMe();
  const [hours, setHours] = useState<(typeof RANGES)[number][0]>('24');
  const { data: d, error, busy, reload } = useFresh('/network/computers/' + encodeURIComponent(route.params.id) + '?hours=' + hours);
  if (d === false) return <Page><Empty icon="desktop-outline" title="Nothing to show" text="This computer is no longer reported." /></Page>;
  const bars = (title: string, now: string, key: string, format: (n: number) => string, max?: number) => <Bars key={key} title={title} now={now} rows={d.series} value={(r) => r[key]} format={format} max={max} hours={Number(hours)} />;
  return <Page loading={!d} error={error} busy={busy} onRefresh={() => void reload()}>{!d ? null : <>
    <View style={s.badges}><Badge value={health(d)} /></View>
    <Text style={s.title} selectable accessibilityRole="header">{d.hostname}</Text>
    {d.problems.length ? <View style={s.gap}>{d.problems.map((p: string) => <Notice key={p} text={p} />)}</View> : null}
    {d.stale ? <Text style={[s.muted, { color: C.amber }]}>Last report {ago(d.reported_at)}. What follows may be out of date.</Text> : null}
    {d.remote && canWrite ? <View style={s.gap}><Button title="Remote control" kind="secondary" onPress={() => navigation.push('RemoteComputer', { id: d.id })} /></View> : null}
    <View style={s.bleed}><Chips label="Range" value={hours} onChange={setHours} options={RANGES} /></View>
    <View style={s.stack}>
      {d.cpu !== null ? bars('Processor', percent(d.cpu), 'cpu', percent, 100) : null}
      {d.mem !== null ? bars('Memory', percent(d.mem) + ' of ' + bytes(d.mem_total), 'mem', percent, 100) : null}</View>
    {d.disks.length ? <Section title="Disks">{d.disks.map((x: any) => <Panel key={x.name} style={s.box} color={x.full ? C.red : undefined}><View accessible accessibilityLabel={`${x.name}, ${percent(x.percent)} full, ${volume(Math.max(0, x.total - x.used))} free`}>
      <View style={s.line}><Text style={s.name} numberOfLines={1} ellipsizeMode="middle">{x.name}</Text><Text style={s.value}>{percent(x.percent)} full</Text></View>
      <View style={s.track}><View style={[s.fill, { width: `${x.percent}%` }]} /></View>
      <Text style={s.small}>{volume(Math.max(0, x.total - x.used))} free of {volume(x.total)}</Text></View></Panel>)}</Section> : null}
    {d.services.length ? <Section title="Services"><Panel style={s.box}>{d.services.map((x: any) => <View key={x.name} style={[s.line, s.fact]} accessible accessibilityLabel={x.name + ', ' + SERVICES[x.state]?.[0]}><Text style={s.name}>{x.name}</Text><Text style={[s.value, { color: SERVICES[x.state]?.[1] || C.white }]}>{SERVICES[x.state]?.[0] || words(x.state)}</Text></View>)}</Panel></Section> : null}
    {d.wifi || d.gateway_ms !== null || d.internet_ms !== null || d.mbps !== null || d.in_bps !== null ? <Section title="Connection">
      {d.wifi ? bars('Wi-Fi signal', percent(d.wifi.signal), 'signal', percent, 100) : null}
      {d.gateway_ms !== null ? bars('Time to the router', ms(d.gateway_ms), 'gateway_ms', ms) : null}
      {d.internet_ms !== null ? bars('Time to the internet', ms(d.internet_ms), 'internet_ms', ms) : null}
      {d.mbps !== null ? bars('Download speed', speed(d.mbps), 'mbps', speed) : null}
      {d.in_bps !== null ? bars('Received', bits(d.in_bps), 'in_bps', bits) : null}
      {d.out_bps !== null ? bars('Sent', bits(d.out_bps), 'out_bps', bits) : null}
      <Facts items={[['Wi-Fi network', d.wifi?.name], ['Linked at', d.wifi?.rate ? speed(d.wifi.rate) : null], ['Speed measured', d.mbps_at && when(d.mbps_at)]]} /></Section> : null}
    {d.processes.length ? <Section title="Busiest programs"><Panel style={s.box}>{d.processes.map((x: any, i: number) => <View key={i} style={[s.line, s.fact]} accessible accessibilityLabel={`${x.name}, processor ${x.cpu.toFixed(1)}%, memory ${bytes(x.mem)}`}><Text style={s.name} numberOfLines={1}>{x.name}</Text><Text style={s.value}>{x.cpu.toFixed(1)}%  ·  {bytes(x.mem)}</Text></View>)}</Panel></Section> : null}
    <Section title="Details"><Facts items={[['System', d.os], ['Running for', d.uptime_s > 0 && days(d.uptime_s)], ['Processor cores', d.cores || null], ['Swap in use', d.swap_total > 0 && bytes(d.swap_used) + ' of ' + bytes(d.swap_total)], ['Kind', d.always_on ? 'Always on' : 'Not always on, so it may go offline without an alert'], ['Addresses', d.ip_addresses.join(', ')], ['Agent version', d.agent_version], ['Last report', when(d.reported_at)]].map(([k, v]): [string, any] => [k as string, v === false ? null : v])} /></Section>
    <Text style={[s.muted, s.gap]}>Reported every two minutes and kept for 7 days. What is reported is set in the agent's own config file.</Text>
  </>}</Page>;
}

// ---------------------------------------------------------------------------

type State = 'new' | 'approved' | 'blocked';
const STATES: Record<State, string> = { new: 'undecided', approved: 'allowed', blocked: 'not_allowed' };
// Days are counted in UTC, so today's can already be tomorrow's here.
const day = (iso: string) => (iso === new Date().toISOString().slice(0, 10) ? 'today' : new Date(iso + 'T12:00:00Z').toLocaleDateString());
const used = (a: any) => meta(a.devices && (a.devices === 1 ? '1 device' : a.devices + ' devices'), a.installed && 'installed on ' + a.installed) || 'not seen lately';
const look = (a: any) => !!a.why && a.state === 'new';

function AppSetup({ demo }: { demo: boolean }) {
  return <><Empty icon="cloud-outline" title="See which cloud apps are in use" text="The agent recognizes well-known work apps by the names that are looked up, and reports only which ones. Every other name stays on its machine." />
    {demo ? <Text style={s.readonly}>The demo server has no apps of its own to show.</Text> : <Section title="Set it up"><Text style={s.text}>On a Windows computer, let the agent read the computer's own lookups (version 1.5.0 or later):</Text><Text style={s.code} selectable>{'"computer": {"apps": true}'}</Text>
      <Text style={s.text}>Or for the whole network, run it on the machine that answers lookups (Pi-hole, dnsmasq, Unbound, BIND or AdGuard Home), with your networks listed, and name its log:</Text><Text style={s.code} selectable>{'"dns_logs": ["/var/log/pihole/pihole.log"]'}</Text>
      <Text style={s.muted}>Tell the people on your network before you switch this on. Installed software shows up here by itself.</Text></Section>}</>;
}

export function CloudAppsScreen({ navigation }: ScreenProps<'CloudApps'>) {
  const { session, canWrite } = useMe(), { data: d, error, busy, reload } = useFresh('/network/apps'), [show, setShow] = useState<'all' | 'look' | State>('all');
  if (d === false) return <Old what="cloud apps" />;
  const apps: any[] = d?.apps || [], n = (f: (a: any) => boolean) => apps.filter(f).length;
  const rows = apps.filter((a) => show === 'all' || (show === 'look' ? look(a) : a.state === show));
  return <Page loading={!d} error={error} busy={busy} onRefresh={() => void reload()}>{!d ? null : !apps.length && !d.watching ? <AppSetup demo={!!session.demo} /> : <>
    <View style={s.bleed}><Chips label="Show" value={show} onChange={setShow} options={[['all', 'All ' + apps.length], ['look', 'Worth a look ' + n(look)], ['new', 'Undecided ' + n((a) => a.state === 'new')], ['approved', 'Allowed ' + n((a) => a.state === 'approved')], ['blocked', 'Not allowed ' + n((a) => a.state === 'blocked')]]} /></View>
    {!canWrite ? <Text style={s.readonly}>{session.demo ? 'The demo does not show who uses them.' : 'Deciding, and seeing who looked an app up, takes an analyst account.'}</Text> : null}
    {rows.length ? <View style={s.stack}>{rows.map((a) => <Row key={a.id} title={a.name} badge={STATES[a.state as State]} stripe={a.state === 'blocked' ? 'down' : look(a) ? 'medium' : a.state === 'approved' ? 'online' : 'offline'} sub={look(a) ? a.why : undefined} meta={meta(a.kind_name, used(a))} onPress={canWrite ? () => navigation.push('CloudApp', { id: a.id }) : undefined} />)}</View>
      : <Empty icon="checkmark-done-outline" title="Nothing here" text={apps.length ? 'No app matches.' : 'Apps appear here as they are looked up.'} />}
    <Text style={[s.muted, s.gap]}>A lookup does not prove that somebody used an app: a page can load something from it. Only the {d.known} apps on the built-in list are recognized. Kept for {d.days} days.</Text>
  </>}</Page>;
}

export function CloudAppScreen({ route, navigation }: ScreenProps<'CloudApp'>) {
  const path = '/network/apps/' + encodeURIComponent(route.params.id), { canWrite } = useMe(), act = useAction(), { data: d, error, busy, reload } = useFresh(path), [all, setAll] = useState(false);
  if (d === false) return <Page><Empty icon="cloud-outline" title="Nothing to show" text="This app is no longer on the list." /></Page>;
  const decide = (state: State) => void act.run(state, async () => { await call('PATCH', path, { state }); await reload(); });
  return <Page loading={!d} error={error} busy={busy} onRefresh={() => void reload()}>{!d ? null : <>
    <View style={s.badges}><Badge value={STATES[d.state as State]} /><Text style={s.muted}>{d.kind_name}</Text></View>
    <Text style={s.title} accessibilityRole="header">{d.name}</Text>
    {d.why ? <View style={s.gap}><Notice text={d.why} tone="info" /></View> : null}{act.error ? <View style={s.gap}><Notice text={act.error} /></View> : null}
    {canWrite ? <View style={s.actions}>
      {d.state !== 'approved' ? <Button title="Allow" busy={act.busy === 'approved'} disabled={!!act.busy} onPress={() => decide('approved')} /> : null}
      {d.state !== 'blocked' ? <Button title="Do not allow" kind="secondary" busy={act.busy === 'blocked'} disabled={!!act.busy} onPress={() => decide('blocked')} /> : null}
      {d.state !== 'new' ? <Link title="Undo the decision" disabled={!!act.busy} onPress={() => decide('new')} /> : null}
      <Text style={s.muted}>{d.state === 'blocked' ? 'An alert is raised when it is looked up. The alert does not say by whom. It does not stop anybody.' : 'Not allowing it raises an alert when it is looked up. It does not stop anybody.'}</Text></View> : null}
    {d.devices.length ? <Section title={`Looked up by (${d.devices.length})`}>{(all ? d.devices : d.devices.slice(0, 20)).map((x: any) => <Row key={x.endpoint_id + x.ip} title={x.label || x.ip} stripe="offline" sub={x.ip && x.ip !== x.label ? x.ip : undefined} meta={meta(x.days === 1 ? 'on 1 day' : `on ${x.days} days`, 'last ' + day(x.last_day))} onPress={x.device_id ? () => navigation.push('Device', { id: x.device_id }) : undefined} />)}
      {d.devices.length > 20 ? <Link title={all ? 'Show fewer' : `Show all ${d.devices.length}`} onPress={() => setAll(!all)} /> : null}</Section> : null}
    {d.installed.length ? <Section title="Installed on">{d.installed.map((x: any) => <Row key={x.endpoint_id} title={x.label} stripe="offline" />)}</Section> : null}
    <Section title="Details"><Facts items={[['Recognized by', d.domains.join(', ')], ['First seen', d.first_seen && when(d.first_seen)], ['Decided by', d.decided_by && d.decided_by + ', ' + when(d.decided_at)]]} /></Section>
    <Text style={[s.muted, s.gap]}>A lookup does not prove that somebody used it: a page can load something from it. Kept for {d.days} days.</Text>
  </>}</Page>;
}

const s = StyleSheet.create({
  muted: { color: C.muted, fontSize: 14, lineHeight: 20, marginTop: 4 }, text: { color: C.white, fontSize: 15, lineHeight: 22 }, readonly: { color: C.amber, fontSize: 14, lineHeight: 20, marginTop: 8 }, gap: { marginTop: 16 }, bleed: { marginHorizontal: -18, marginTop: 10 }, stack: { gap: 10, marginTop: 12 },
  title: { fontSize: 24, lineHeight: 30, fontWeight: '800', color: C.white, marginTop: 8 }, badges: { flexDirection: 'row', alignItems: 'center', gap: 12 }, actions: { gap: 10, marginTop: 16 },
  code: { fontFamily: MONO, color: C.yellow, fontSize: 13, padding: 12, borderWidth: 1, borderColor: C.line, backgroundColor: '#05060F' },
  box: { paddingHorizontal: 16, paddingVertical: 12 }, line: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'baseline', gap: 10 }, fact: { minHeight: 34, alignItems: 'center' }, name: { flex: 1, color: C.white, fontSize: 15, fontWeight: '700' }, value: { color: C.white, fontSize: 14 }, small: { fontFamily: MONO, color: C.muted, fontSize: 11, marginTop: 6 },
  track: { height: 7, marginTop: 8, backgroundColor: '#1A2438' }, fill: { height: 7, backgroundColor: '#1FA588', borderTopRightRadius: 2, borderBottomRightRadius: 2 },
});
