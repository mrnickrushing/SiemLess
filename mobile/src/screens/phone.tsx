import React, { useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { AppState, Share, StyleSheet, Text, View } from 'react-native';
import { useFocusEffect } from '@react-navigation/native';
import Lan, { Fact, Wifi } from '../../modules/lan-scan';
import Radio from '../../modules/pocket-radio';
import { call, get, saveWifi, Saved, savedWifi } from '../api';
import { useAction, useMe } from '../data';
import { byAddress, grouped, Near, parseNear, report, sum } from '../lan';
import { Heard, heard as hear } from '../radio';
import { ScreenProps } from '../nav';
import { C, MONO, when } from '../theme';
import { Ask, Button, Confirm, Empty, Facts, Field, Link, Notice, Page, Panel, Row, Section } from '../ui';
import { meta } from './health';

type Host = { ip: string; ms: number; ports?: number[]; facts?: Fact[]; error?: string };
type Scan = { wifi: Wifi; at: string; hosts: Host[]; done: boolean };
// Kept while the app runs, so that a scan survives leaving the screen. Nothing of it is stored or sent.
let scan: Scan | null = null, job = '', step = '', failed = '', halt = false, near: Near[] = [], version = 0;
const heard = new Set<() => void>(), tell = () => { version++; heard.forEach((f) => f()); };
const useScan = () => useSyncExternalStore((f) => { heard.add(f); return () => heard.delete(f); }, () => version);
const put = (h: Host) => { if (scan) scan = { ...scan, hosts: [...scan.hosts.filter((x) => x.ip !== h.ip), h].sort(byAddress) }; tell(); };
Lan?.addListener('progress', (e) => { step = e.total ? (e.what === 'ports' ? 'Trying ports, ' : 'Looking for devices, ') + Math.floor((100 * e.done) / e.total) + '%' : e.what; tell(); });
Lan?.addListener('found', (e) => put({ ...scan?.hosts.find((x) => x.ip === e.ip), ...e }));
AppState.addEventListener('change', (s) => { if (s === 'background') halt = true; });

async function run(name: string, f: () => Promise<void>) {
  if (job) return;
  job = name; step = ''; failed = ''; halt = false; tell();
  try { await f(); } catch (e: any) { failed = e?.code === 'stopped' ? 'Stopped. iOS lets apps scan only while they are open.' : String(e?.message || e).replace(/^.*?→ Caused by: /s, ''); } finally { job = ''; step = ''; tell(); }
}
const stop = () => { halt = true; Lan?.stop(); };
const sweep = (wifi: Wifi) => run('sweep', async () => { scan = { wifi, at: new Date().toISOString(), hosts: [], done: false }; tell(); await Lan!.sweep(wifi.cidr); if (scan) scan = { ...scan, done: true }; });
async function look(ip: string, every: boolean) {
  const r = await Lan!.inspect(scan!.wifi.cidr, ip, every), h = scan?.hosts.find((x) => x.ip === ip);
  if (h) put({ ...h, ...r, error: undefined });
}
const inspect = (ip: string, every: boolean) => run(ip, () => look(ip, every));
const inspectAll = () => run('all', async () => { for (const h of scan!.hosts.filter((x) => !x.facts)) { if (halt) break; job = 'all ' + h.ip; tell(); await look(h.ip, false); } });

const Missing = () => <Empty icon="wifi-outline" title="Needs a newer build" text="Scanning from the phone came with build 5. Install it from TestFlight." />;

export function PhoneScanScreen({ navigation }: ScreenProps<'PhoneScan'>) {
  useScan();
  const act = useAction(), [wifi, setWifi] = useState<Wifi | null | undefined>(undefined), [saved, setSaved] = useState<Saved[]>([]), [ask, setAsk] = useState<Ask | null>(null), [adding, setAdding] = useState(false), [ssid, setSsid] = useState(''), [password, setPassword] = useState('');
  const load = useCallback(async () => { if (Lan) setWifi(await Lan.current().catch(() => null)); }, []);
  useEffect(() => { void savedWifi().then(setSaved); const s = AppState.addEventListener('change', (x) => { if (x === 'active') void load(); }); return () => s.remove(); }, [load]);
  useFocusEffect(useCallback(() => { void load(); }, [load]));
  if (!Lan) return <Page><Missing /></Page>;
  const join = (w: Saved) => act.run('join ' + w.ssid, async () => { try { await Lan!.join(w.ssid, w.password); } catch (e: any) { if (e?.code === 'denied') return; throw new Error('Could not join ' + w.ssid + '. Check its name and password, and that it is in reach.'); } for (let i = 0; i < 12; i++) { const n = await Lan!.current(); setWifi(n); if (n?.ssid === w.ssid) return; await new Promise((ok) => setTimeout(ok, 700)); } });
  const add = () => act.run('add', async () => { const n = ssid.trim(); if (!n || new TextEncoder().encode(n).length > 32) throw new Error('A Wi-Fi name has 1 to 32 characters.'); if (password && (password.length < 8 || password.length > 63)) throw new Error('A Wi-Fi password has 8 to 63 characters. Leave it empty for an open network.'); setSaved(await saveWifi(n, password)); setSsid(''); setPassword(''); setAdding(false); });
  const here = !!scan && scan.wifi.cidr === wifi?.cidr, waiting = scan?.hosts.filter((h) => !h.facts).length || 0;
  return <Page onRefresh={() => void load()}>
    {failed ? <Notice text={failed} /> : null}{act.error && !ask ? <Notice text={act.error} /> : null}
    <Section title="This phone's Wi-Fi">{wifi ? <Panel style={p.panel}><Text style={p.host}>{wifi.ssid || 'Wi-Fi'}</Text><Text style={p.mono}>{wifi.cidr}</Text>
      <Text style={p.muted}>{meta(wifi.router && 'Router ' + wifi.router, 'this phone ' + wifi.address, wifi.bssid)}</Text></Panel> : <Text style={p.muted}>{wifi === null ? 'Not on a Wi-Fi with private addresses. Join one, then pull down.' : 'Looking'}</Text>}
      {wifi && !job ? <View style={p.gap}><Button title={here ? 'Scan again' : 'Scan this network'} onPress={() => void sweep(wifi)} /><Text style={p.muted}>Scan only networks that are yours or whose owner agreed. Keep the app open meanwhile.</Text></View> : null}
      {job ? <View style={p.gap}><Text style={p.text} accessibilityLiveRegion="polite">{job.startsWith('all ') ? job.slice(4) + ': ' : ''}{step || 'Starting'}</Text><Button title="Stop" kind="secondary" onPress={stop} /></View> : null}</Section>
    {scan ? <Section title={scan.hosts.length + (scan.hosts.length === 1 ? ' device' : ' devices')}><Text style={p.muted}>{meta(scan.wifi.ssid || scan.wifi.cidr, when(scan.at), !scan.done && job !== 'sweep' && 'not finished')}</Text>
      {scan.hosts.map((h) => { const s = h.facts ? sum(h.facts) : null; return <Row key={h.ip} title={s?.name || (h.ip === scan!.wifi.router ? 'Router' : h.ip)} sub={meta((s?.name || h.ip === scan!.wifi.router) && h.ip, s?.what, s?.system)} meta={meta(Math.round(h.ms) + ' ms', h.ports ? h.ports.length + (h.ports.length === 1 ? ' open port' : ' open ports') : 'not inspected', s?.mac)} onPress={() => navigation.push('PhoneDevice', { ip: h.ip })} />; })}
      {waiting && !job && here ? <View style={p.gap}><Button title={waiting === 1 ? 'Inspect the last one' : 'Inspect all ' + waiting} onPress={() => void inspectAll()} /><Text style={p.muted}>About 10 to 20 seconds for each. Asks them what they are. No passwords are tried.</Text></View> : null}
      {scan.hosts.length && !job ? <Link title="Share the results" onPress={() => void Share.share({ message: report(scan!.wifi, when(scan!.at), scan!.hosts) })} /> : null}</Section> : null}
    <Section title="Saved networks">{saved.map((w) => <View key={w.ssid} style={p.line}><Text style={[p.text, p.grow]}>{w.ssid}</Text><Link title={act.busy === 'join ' + w.ssid ? 'Joining' : wifi?.ssid === w.ssid ? 'Joined' : 'Join'} disabled={!!act.busy || !!job || wifi?.ssid === w.ssid} onPress={() => void join(w)} />
      <Link title="Remove" color={C.red} disabled={!!act.busy} onPress={() => { act.setError(''); setAsk({ title: 'Remove ' + w.ssid + '?', text: 'Its password is deleted from SiemLess, and iOS forgets the network if SiemLess added it.', confirm: 'Remove', danger: true, run: () => act.run('remove', async () => { await Lan!.leave(w.ssid).catch(() => undefined); setSaved(await saveWifi(w.ssid, null)); }) }); }} /></View>)}
      {adding ? <View style={p.gap}><Field label="Wi-Fi name" value={ssid} onChangeText={setSsid} maxLength={32} /><Field label="Password" value={password} onChangeText={setPassword} secureTextEntry maxLength={63} textContentType="none" hint="Empty for an open network. Kept in this phone's Keychain and never sent to your server." />
        <Button title="Save" busy={act.busy === 'add'} onPress={() => void add()} /><Link title="Cancel" onPress={() => { setAdding(false); setSsid(''); setPassword(''); }} /></View> : <View style={p.gap}><Button title="Add a network" kind="secondary" onPress={() => { act.setError(''); setAdding(true); }} /><Button title="Nearby Wi-Fi" kind="secondary" onPress={() => navigation.push('NearWifi')} /></View>}</Section>
    <Confirm ask={ask} busy={!!act.busy} error={act.error} onClose={() => setAsk(null)} />
  </Page>;
}

export function PhoneDeviceScreen({ route }: ScreenProps<'PhoneDevice'>) {
  useScan();
  const ip = route.params.ip, h = scan?.hosts.find((x) => x.ip === ip);
  if (!Lan || !h) return <Page><Empty icon="wifi-outline" title="No longer here" text="Scan again to see this device." /></Page>;
  const s = h.facts ? sum(h.facts) : null, mine = job === ip || job === 'all ' + ip;
  return <Page>
    <Text style={p.title} selectable accessibilityRole="header">{s?.name || ip}</Text>
    {failed ? <Notice text={failed} /> : null}
    <Section title="Summary"><Facts items={[['Address', ip], ['Says it is', s?.what], ['System', s?.system], ['Hardware address', s?.mac || (h.facts ? 'Not told. iOS hides it from apps' : null)], ['Answers in', Math.round(h.ms) + ' ms'], ['Open ports', h.ports ? h.ports.join(', ') || 'None of those tried' : null]]} /></Section>
    {mine ? <View style={p.gap}><Text style={p.text} accessibilityLiveRegion="polite">{step || 'Starting'}</Text><Button title="Stop" kind="secondary" onPress={stop} /></View>
      : <View style={p.gap}><Button title={h.facts ? 'Inspect again' : 'Inspect this device'} disabled={!!job} onPress={() => void inspect(ip, false)} /><Button title="Inspect every port" kind="secondary" disabled={!!job} onPress={() => void inspect(ip, true)} /><Text style={p.muted}>Every port means all 65,535, which takes about five minutes. Only what the device tells anybody is read, and it can claim anything.</Text></View>}
    {h.facts ? (h.facts.length ? grouped(h.facts).map(([name, facts]) => <Section key={name} title={name}><Facts items={facts.map((f): [string, any] => [f.label, f.value])} /></Section>) : <Section title="What it says"><Text style={p.muted}>Nothing. Phones and computers with a firewall often answer no questions.</Text></Section>) : null}
    {h.facts ? <Link title="Share" onPress={() => void Share.share({ message: report(scan!.wifi, when(scan!.at), [h]) })} /> : null}
  </Page>;
}

/** The Wi-Fi the computers with an agent have in reach. They find it by themselves; nothing is sent for it. */
function Agents() {
  const { canWrite } = useMe(), act = useAction(), [probes, setProbes] = useState<any[]>([]), [found, setFound] = useState<{ host: string; list: any[] } | null>(null), alive = useRef(true);
  useEffect(() => { alive.current = true; get('/network').then((x) => { if (alive.current) setProbes((x.probes || []).filter((y: any) => y.wifi)); }).catch(() => {}); return () => { alive.current = false; }; }, []);
  if (!canWrite || !probes.length) return null;
  const ask = (p: any) => act.run(p.id, async () => {
    let x = await call('POST', '/network/wifi', { endpoint_id: p.id });
    while (alive.current && !['done', 'failed'].includes(x.status)) { await new Promise((ok) => setTimeout(ok, 1500)); if (alive.current) x = await get('/network/wifi/' + x.id); }
    if (x.status === 'failed') throw new Error(x.error || 'That did not work.');
    if (alive.current) setFound({ host: p.hostname, list: x.stations || [] });
  });
  return <><Section title="From a computer"><Text style={p.muted}>A computer with an agent can list the Wi-Fi around it. It shows what is near the computer, not near this phone.</Text>
    {act.error ? <View style={p.gap}><Notice text={act.error} /></View> : null}
    {probes.map((x) => <View key={x.id} style={p.gap}><Button title={x.hostname + (x.online ? '' : ', offline')} kind="secondary" busy={act.busy === x.id} disabled={!!act.busy || !x.online} onPress={() => void ask(x)} /></View>)}</Section>
    {found ? <Section title={found.list.length + ' near ' + found.host}>{found.list.length ? found.list.map((x, i) => <Row key={i} title={x.ssid || 'Hidden network'} sub={x.bssid} meta={meta(x.joined && 'joined', x.signal && x.signal + '% signal', x.channel && 'channel ' + x.channel, x.security)} />) : <Text style={p.muted}>It found none.</Text>}</Section> : null}</>;
}

let found: { at: string; list: Heard[] } | null = null;
/** A small board that listens for Wi-Fi and tells this phone over Bluetooth. Nothing of it is stored or sent. */
function Pocket() {
  const act = useAction(), [step, setStep] = useState('');
  useEffect(() => { const s = Radio?.addListener('step', (e) => setStep(e.what)); return () => { s?.remove(); Radio?.cancel(); }; }, []);
  if (!Radio) return null;
  const go = () => act.run('radio', async () => {
    const round = Math.floor(Math.random() * 256); setStep('');
    found = { list: hear(await Radio!.scan(round), round), at: new Date().toISOString() }; tell();
  });
  return <><Section title="From the pocket radio"><Text style={p.muted}>A small board you carry. It only listens, and nobody else's Wi-Fi is touched. To pair a new phone, plug the radio in and scan within two minutes.</Text>
    {act.error ? <View style={p.gap}><Notice text={act.error} /></View> : null}
    <View style={p.gap}>{act.busy ? <Text style={p.text} accessibilityLiveRegion="polite">{step || 'Starting'}</Text> : null}
      <Button title={found ? 'Scan again' : 'Scan with the radio'} kind="secondary" busy={!!act.busy} onPress={() => void go()} />{act.busy ? <Link title="Stop" onPress={() => Radio!.cancel()} /> : null}</View></Section>
    {found ? <Section title={found.list.length + (found.list.length === 1 ? ' router' : ' routers') + ' here'}><Text style={p.muted}>{when(found.at)}</Text>{found.list.map((x) => <Row key={x.bssid} title={x.ssid || 'Hidden network'} sub={x.bssid}
      meta={meta(x.rssi !== null && x.rssi + ' dBm, ' + (x.rssi > -55 ? 'strong' : x.rssi > -70 ? 'good' : 'weak'), x.channel !== null && 'channel ' + x.channel, x.security)} />)}</Section> : null}</>;
}

export function NearWifiScreen() {
  useScan();
  const [text, setText] = useState(''), [none, setNone] = useState(false);
  return <Page>
    <Pocket />
    <Agents />
    <Text style={p.text}>iOS shows no app the Wi-Fi around you, except Apple's own AirPort Utility. SiemLess can read what that one finds.</Text>
    <Section title="How">{['Install AirPort Utility from the App Store.', 'In Settings, Apps, AirPort Utility, switch on Wi-Fi Scanner.', 'Open it, tap Wi-Fi Scan, then Scan. Stop it after a while.', 'Tap the share button, choose Copy, and paste here.'].map((t, i) => <View key={t} style={p.line}><Text style={p.number}>{i + 1}</Text><Text style={[p.text, p.grow]}>{t}</Text></View>)}</Section>
    <View style={p.gap}><Field label="Scan results" value={text} onChangeText={setText} multiline error={none ? 'No networks were found in that text.' : undefined} /></View>
    <Button title="Read" disabled={!text.trim()} onPress={() => { const n = parseNear(text); setNone(!n.length); if (n.length) { near = n; setText(''); tell(); } }} />
    {near.length ? <Section title={near.length + (near.length === 1 ? ' router' : ' routers')}>{near.map((n) => <Row key={n.bssid} title={n.ssid || 'Hidden network'} sub={n.bssid} meta={meta(n.rssi !== null && n.rssi + ' dBm, ' + (n.rssi > -55 ? 'strong' : n.rssi > -70 ? 'good' : 'weak'), n.channel !== null && 'channel ' + n.channel)} />)}</Section> : null}
  </Page>;
}

const p = StyleSheet.create({ panel: { padding: 16 }, host: { color: C.white, fontSize: 17, fontWeight: '800' }, mono: { fontFamily: MONO, color: C.white, fontSize: 13, marginTop: 6 }, muted: { color: C.muted, fontSize: 14, lineHeight: 20, marginTop: 4 }, text: { color: C.white, fontSize: 15, lineHeight: 22 }, gap: { gap: 10, marginTop: 14 }, line: { flexDirection: 'row', alignItems: 'center', gap: 12 }, grow: { flex: 1 }, number: { fontFamily: MONO, color: C.pink, fontSize: 15 }, title: { fontSize: 24, lineHeight: 30, fontWeight: '800', color: C.white } });
