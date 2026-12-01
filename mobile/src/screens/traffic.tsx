import React, { useCallback, useState } from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import { useFocusEffect } from '@react-navigation/native';
import { call, useAction, useLoad, useMe } from '../data';
import { ScreenProps, useNav } from '../nav';
import { ago, C, MONO, when } from '../theme';
import { Button, Chips, Empty, Link, Notice, Page, Panel, Row, Section } from '../ui';
import { bits, loadNetwork, meta, useRefresh } from './health';

const RANGES = [['1', '1 hour'], ['24', '24 hours'], ['168', '7 days']] as const;
const PARTS = ['Received', 'Sent'] as const, COLORS = { Received: '#1FA588', Sent: '#8A7BFF' };
export const volume = (n: number) => { for (const [size, unit] of [[1e12, ' TB'], [1e9, ' GB'], [1e6, ' MB'], [1e3, ' kB']] as const) if (n >= size) return (n / size >= 100 ? Math.round(n / size) : Number((n / size).toFixed(1))) + unit; return n + ' B'; };
const total = (x: any) => x.in + x.out;

/** Average rates of each step, as columns from one baseline. A step nothing was reported for leaves a gap. */
function Columns({ title, color, rows, value, d }: { title: string; color: string; rows: any[]; value: (r: any) => number; d: any }) {
  const count = Math.round((d.hours * 3600) / d.step_s), cells: (number | null)[] = Array.from({ length: count }, () => null), last = Math.floor(Date.now() / 1000 / d.step_s);
  // The step that is still going on would look like a drop.
  const end = d.step_s > 300 ? last - 1 : last;
  for (const r of rows) { const i = count - 1 - (end - Math.round(+new Date(r.at) / 1000 / d.step_s)); if (i >= 0 && i < count) cells[i] = (value(r) * 8) / d.step_s; }
  const top = Math.max(0, ...cells.map((c) => c ?? 0)), sum = volume(rows.reduce((a, r) => a + value(r), 0)), any = cells.some((c) => c !== null);
  return <Panel style={t.chart}><View accessible accessibilityLabel={`${title} ${sum}.` + (any ? ` Highest rate ${bits(top)}.` : '')}>
    <View style={t.line}><View style={t.key}><View style={[t.swatch, { backgroundColor: color }]} /><Text style={t.label}>{title}</Text></View><Text style={t.now}>{sum}</Text></View>
    {any ? <><View style={t.bars}>{cells.map((c, i) => <View key={i} style={t.slot}>{c === null ? null : <View style={[t.bar, { backgroundColor: color, height: `${top ? Math.max(3, (c / top) * 100) : 3}%` }]} />}</View>)}</View>
      <View style={t.line}><Text style={t.axis}>{d.hours === 168 ? '7 days ago' : d.hours + ' h ago'}</Text><Text style={t.axis}>highest {bits(top)}</Text><Text style={t.axis}>Now</Text></View></> : null}
  </View></Panel>;
}

type Item = { key: string; name: string; sub?: string; in: number; out: number; onPress?: () => void };
function Ranked({ title, note, items }: { title: string; note?: string; items: Item[] }) {
  const [all, setAll] = useState(false), top = Math.max(1, ...items.map(total));
  if (!items.length) return null;
  return <Section title={title}>{note ? <Text style={t.muted}>{note}</Text> : null}
    <View style={t.key}>{PARTS.map((p) => <View key={p} style={[t.key, { marginRight: 14 }]}><View style={[t.swatch, { backgroundColor: COLORS[p] }]} /><Text style={t.axis}>{p}</Text></View>)}</View>
    {(all ? items : items.slice(0, 8)).map((r) => <Pressable key={r.key} disabled={!r.onPress} onPress={r.onPress} style={({ pressed }) => [t.item, pressed && { opacity: 0.7 }]} accessible accessibilityRole={r.onPress ? 'button' : undefined}
      accessibilityLabel={`${r.name}, ${volume(total(r))}: received ${volume(r.in)}, sent ${volume(r.out)}`}>
      <View style={t.line}><Text style={t.name} numberOfLines={1}>{r.name}</Text><Text style={t.amount}>{volume(total(r))}</Text></View>
      {r.sub ? <Text style={t.axis} numberOfLines={1}>{r.sub}</Text> : null}
      <View style={t.track}><View style={[t.fill, { width: `${(r.in / top) * 100}%`, backgroundColor: COLORS.Received }]} /><View style={[t.fill, { width: `${(r.out / top) * 100}%`, backgroundColor: COLORS.Sent }]} /></View>
    </Pressable>)}
    {items.length > 8 ? <Link title={all ? 'Show fewer' : `Show all ${items.length}`} onPress={() => setAll(!all)} /> : null}</Section>;
}

function Setup() {
  return <><Empty icon="swap-vertical-outline" title="See what the traffic is about" text="Many routers, firewalls and switches can send summaries of their traffic (NetFlow, IPFIX or sFlow) to the agent. It adds them up by device and service." />
    <Section title="Set it up"><Text style={t.text}>Add this to the agent's config file on its own machine, with its own address and the router's, then restart the agent (version 1.4.0 or later):</Text>
      <Text style={t.code} selectable>{'"flows": {\n  "listen": ["192.168.1.5:2055"],\n  "exporters": ["192.168.1.1"]\n}'}</Text>
      <Text style={t.text}>Then switch the export on in the router, to that address and port.</Text>
      <Text style={t.muted}>Whom your devices talk to is left out unless you add "peers": true. The contents of traffic are never seen.</Text></Section></>;
}

export function TrafficScreen({ route, navigation }: ScreenProps<'Traffic'>) {
  const { probe, device } = route.params, [hours, setHours] = useState<(typeof RANGES)[number][0]>('24'), [exporter, setExporter] = useState('');
  const path = '/network/probes/' + encodeURIComponent(probe) + '/traffic?hours=' + hours + (exporter ? '&exporter=' + exporter : '') + (device ? '&device=' + encodeURIComponent(device) : '');
  const { data: d, error, busy, reload } = useLoad<any>(path, loadNetwork);
  useRefresh(reload, false);
  if (d === false) return <Page><Empty icon="swap-vertical-outline" title="Your server needs an update" text="It does not have traffic yet." /></Page>;
  const x = d?.exporters.find((e: any) => e.ip === d.exporter);
  const talker = (r: any, open: boolean): Item => ({ key: r.ip, name: r.label, sub: r.label === r.ip ? undefined : r.ip, in: r.in, out: r.out, onPress: open ? () => navigation.push('Traffic', { probe, device: r.ip }) : undefined });
  const rest = d ? [d.total.internal && volume(d.total.internal) + ' stayed between your devices', d.total.v6 && volume(d.total.v6) + ' was IPv6, which is not told apart by device', d.total.other && volume(d.total.other) + ' was between addresses outside your networks'].filter(Boolean) : [];
  return <Page loading={!d} error={error} busy={busy} onRefresh={() => void reload()}>{!d ? null : !x ? <Setup /> : <>
    <Text style={t.title} accessibilityRole="header">{d.device ? d.device.label : 'All devices'}</Text>
    {d.device?.id ? <Link title="Open device" onPress={() => navigation.push('Device', { id: d.device.id })} /> : null}
    <View style={t.bleed}><Chips label="Range" value={hours} onChange={setHours} options={RANGES} /></View>
    {d.exporters.length > 1 ? <View style={t.bleed}><Chips label="Counted by" value={d.exporter} onChange={setExporter} options={d.exporters.map((e: any) => [e.ip, e.label] as const)} /></View> : null}
    {x.silent ? <View style={t.gap}><Notice text={`Nothing from ${x.label} since ${when(x.reported_at)}. What is shown may be out of date.`} /></View> : null}
    <Section title={d.device ? 'Traffic' : 'To and from elsewhere'}><Columns title="Received" color={COLORS.Received} rows={d.series} value={(r) => r.in} d={d} /><Columns title="Sent" color={COLORS.Sent} rows={d.series} value={(r) => r.out} d={d} />
      {!d.device && rest.length ? <Text style={t.muted}>{rest.join('. ')}.</Text> : null}</Section>
    {d.device ? null : <Ranked title="Devices" items={d.devices.map((r: any) => talker(r, true))} />}
    <Ranked title="Services" note="By port, so a service on an unusual port may be named wrong." items={d.apps.map((a: any) => ({ key: a.name, name: a.name, sub: a.ports.length && !a.name.endsWith(a.ports[0]) ? a.ports.join(', ') : undefined, in: a.in, out: a.out }))} />
    <Ranked title="Talks to" items={d.peers.map((r: any) => talker(r, false))} />
    <Text style={[t.muted, t.gap]}>Counted by {x.label} ({x.format || 'format unknown'}).{x.sampled ? ' It only looks at some packets, so amounts are estimates.' : ''}{x.bad ? ' Part of what it sent could not be read.' : ''} It only counts what passes through it. Traffic between two of your devices counts for both. Kept for 7 days.{x.peers ? '' : ' Whom devices talk to is not recorded.'}</Text>
  </>}</Page>;
}

// ---------------------------------------------------------------------------

const TYPES: Record<string, string> = { ios: 'Cisco IOS', nxos: 'Cisco NX-OS', eos: 'Arista EOS', junos: 'Juniper Junos', routeros: 'MikroTik RouterOS', fortios: 'Fortinet FortiOS', openwrt: 'OpenWrt', pfsense: 'pfSense', opnsense: 'OPNsense' };
const lines = (v: any) => (v.added === null ? 'First backup' : [v.added && v.added + ' added', v.removed && v.removed + ' removed'].filter(Boolean).join(', ') || 'Reordered');
const configsPath = (device: string) => '/network/devices/' + encodeURIComponent(device);

/** The part of a device's screen about its configuration. */
export function ConfigRow({ d }: { d: any }) {
  const nav = useNav(), b = d.config;
  if (!b) return null;
  const changed = b.versions[0]?.added !== null && b.versions[0];
  return <Section title="Configuration"><Row title="Backups" sub={b.failing ? 'Backing it up does not work' : !b.ok_at ? 'Never backed up' : 'Backed up ' + ago(b.ok_at)} meta={changed ? 'last change ' + ago(changed.at) : undefined}
    stripe={b.failing ? 'down' : b.stale || b.error ? 'medium' : 'online'} onPress={() => nav.push('Configs', { device: d.id })} /></Section>;
}

export function ConfigsScreen({ route, navigation }: ScreenProps<'Configs'>) {
  const { device } = route.params, { canWrite, session } = useMe(), act = useAction(), { data: d, error, busy, reload } = useLoad<any>(configsPath(device));
  const b = d?.config;
  useRefresh(reload, !!b?.waiting);
  useFocusEffect(useCallback(() => { void reload(); }, [reload]));
  return <Page loading={!d} error={error} busy={busy} onRefresh={() => void reload()}>{!d ? null : !b ? <Empty icon="document-text-outline" title="Nothing to show" text="This device's configuration is not backed up." /> : <>
    <Text style={t.title} accessibilityRole="header">{d.label}</Text><Text style={t.muted}>{TYPES[b.type] || b.type}</Text>
    {b.error ? <View style={t.gap}><Notice text={'The last backup did not work: ' + b.error + '.'} /></View> : null}{act.error ? <View style={t.gap}><Notice text={act.error} /></View> : null}
    <Text style={[t.text, t.gap]} accessibilityLiveRegion="polite">{b.ok_at ? 'Backed up ' + ago(b.ok_at) + '.' : 'Never backed up.'}</Text>
    {b.ok_at && b.stale ? <Text style={[t.muted, { color: C.amber }]}>Changes since then are not known.</Text> : null}
    {canWrite ? <View style={t.gap}><Button title={b.waiting ? 'Waiting for the agent' : 'Check now'} kind="secondary" busy={act.busy === 'now'} disabled={b.waiting || !d.probe_online || !!act.busy} onPress={() => void act.run('now', async () => { await call('POST', configsPath(device) + '/configs'); await reload(); })} /></View> : null}
    <Section title={`Versions (${b.versions.length})`}>{b.versions.map((v: any) => <Row key={v.id} title={when(v.at)} sub={lines(v)} stripe={v.added === null ? 'offline' : 'medium'} onPress={canWrite ? () => navigation.push('Config', { device, version: v.id }) : undefined} />)}
      {!canWrite ? <Text style={t.readonly}>{session.demo ? 'The demo does not show what is in them.' : 'Reading them takes an analyst account.'}</Text> : null}</Section>
    <Text style={[t.muted, t.gap]}>Checked every hour. A change raises an alert. The complete backups are on the agent's machine: passwords and keys are removed before anything is sent here.</Text>
  </>}</Page>;
}

const MARKS: Record<string, [string, string, string]> = { '+': ['+', C.green, 'Added: '], '-': ['−', C.red, 'Removed: '], '=': [' ', 'transparent', ''] };
const CHUNK = 300;
export function ConfigScreen({ route }: ScreenProps<'Config'>) {
  const { device, version } = route.params, { data: c, error, busy, reload } = useLoad<any>(configsPath(device) + '/configs/' + encodeURIComponent(version));
  const [view, setView] = useState<'changes' | 'whole'>('changes'), [many, setMany] = useState(1);
  const full = c && (view === 'whole' || !c.changes), all: string[] = full ? c.text.replace(/\n$/, '').split('\n') : [];
  let room = CHUNK * many; // thousands of lines at once would freeze a phone
  const hunks = c && !full ? c.changes.filter((x: any) => { const show = room > 0; room -= x.lines.length; return show; }) : [];
  return <Page loading={!c} error={error} busy={busy} onRefresh={() => void reload()}>{!c ? null : <>
    <Text style={t.title} accessibilityRole="header">{when(c.at)}</Text>
    <Text style={t.muted}>{c.against ? `Compared with ${when(c.against.at)}. Lines: ${lines(c)}.` : 'The first backup, so there is nothing to compare with.'}</Text>
    {c.changes ? <View style={t.bleed}><Chips label="View" value={view} onChange={(v) => { setView(v); setMany(1); }} options={[['changes', 'Changes'], ['whole', 'Whole configuration']]} /></View> : null}
    {c.too_different ? <Text style={[t.muted, t.gap]}>Too much changed to show it line by line.</Text> : null}
    {hunks.map((x: any) => <View key={x.line} style={t.hunk}><Text style={t.where}>{meta('Line ' + x.line, x.under && 'in ' + x.under)}</Text>
      {x.lines.map((l: any, i: number) => <View key={i} style={[t.diff, { backgroundColor: l.op === '=' ? 'transparent' : MARKS[l.op][1] + '1F', borderLeftColor: MARKS[l.op][1] }]} accessible accessibilityLabel={MARKS[l.op][2] + l.text}><Text style={t.sign}>{MARKS[l.op][0]}</Text><Text style={t.mono} selectable>{l.text}</Text></View>)}</View>)}
    {full ? <View style={t.hunk}>{all.slice(0, CHUNK * many).map((l, i) => <Text key={i} style={[t.mono, t.whole]} selectable>{l || ' '}</Text>)}</View> : null}
    {(full ? all.length > CHUNK * many : c.changes && hunks.length < c.changes.length) ? <Link title="Show more" onPress={() => setMany(many + 1)} /> : null}
    <Text style={[t.muted, t.gap]}>Passwords and keys were removed by the agent before this was sent. A mark like {'<removed:1a2b3c4d>'} stands for one, and changes when it does.</Text>
  </>}</Page>;
}

const t = StyleSheet.create({
  muted: { color: C.muted, fontSize: 14, lineHeight: 20, marginTop: 4 }, text: { color: C.white, fontSize: 15, lineHeight: 22 }, readonly: { color: C.amber, fontSize: 14, marginTop: 8 }, gap: { marginTop: 16 }, bleed: { marginHorizontal: -18, marginTop: 10 },
  title: { fontSize: 24, lineHeight: 30, fontWeight: '800', color: C.white, marginTop: 8 }, code: { fontFamily: MONO, color: C.yellow, fontSize: 13, padding: 12, borderWidth: 1, borderColor: C.line, backgroundColor: '#05060F' },
  chart: { padding: 16 }, line: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'baseline', gap: 10 }, key: { flexDirection: 'row', alignItems: 'center', gap: 8 }, swatch: { width: 10, height: 10 }, label: { color: C.muted, fontSize: 14 }, now: { color: C.white, fontSize: 17, fontWeight: '800' }, axis: { fontFamily: MONO, color: C.muted, fontSize: 11 },
  bars: { flexDirection: 'row', height: 56, gap: 2, marginTop: 12, marginBottom: 6, borderBottomWidth: 1, borderBottomColor: C.line }, slot: { flex: 1, justifyContent: 'flex-end' }, bar: { borderTopLeftRadius: 2, borderTopRightRadius: 2 },
  item: { minHeight: 44, justifyContent: 'center', paddingVertical: 4 }, name: { flex: 1, color: C.white, fontSize: 15, fontWeight: '700' }, amount: { color: C.white, fontSize: 14 }, track: { flexDirection: 'row', gap: 2, height: 7, marginTop: 6 }, fill: { flexShrink: 1, borderTopRightRadius: 2, borderBottomRightRadius: 2 },
  hunk: { marginTop: 16, borderWidth: 1, borderColor: C.line, backgroundColor: C.panel, paddingBottom: 6 }, where: { fontFamily: MONO, color: C.muted, fontSize: 11, paddingHorizontal: 10, paddingVertical: 6, borderBottomWidth: 1, borderBottomColor: C.line, marginBottom: 6 }, diff: { flexDirection: 'row', borderLeftWidth: 3, paddingRight: 8 }, sign: { fontFamily: MONO, color: C.white, fontSize: 12, lineHeight: 18, width: 20, textAlign: 'center' },
  mono: { flex: 1, fontFamily: MONO, color: C.white, fontSize: 12, lineHeight: 18 }, whole: { paddingHorizontal: 10 },
});
