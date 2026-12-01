import React, { useCallback, useEffect, useState } from 'react';
import { StyleSheet, Text, View } from 'react-native';
import { useFocusEffect } from '@react-navigation/native';
import { pair, Pairing, pairings } from '../api';
import { Action, approve, readSecret } from '../approve';
import { call, useAction, useLoad, useMe } from '../data';
import { ScreenProps } from '../nav';
import { ago, C, MONO, when } from '../theme';
import { Ask, Badge, Button, Confirm, Empty, Facts, Field, Link, Notice, Page, Row, Section } from '../ui';
import { days, loadNetwork, meta, useRefresh } from './health';

const OPEN = ['waiting', 'sent', 'running'];
const DOES: Record<string, string> = { restart: 'Restart', run: 'Run', reboot: 'Reboot', session: 'Session' };
const title = (u: any) => (u.kind === 'session' ? (u.target.startsWith('terminal') ? 'Terminal' : u.target ? 'Tunnel to ' + u.target.replace(/^tunnel /, '') : 'Session') : [DOES[u.kind], u.target].filter(Boolean).join(' '));
const badge = (u: any) => (u.status === 'sent' ? 'waiting' : u.status);
const stripe = (u: any) => (u.status === 'refused' || u.status === 'failed' ? 'down' : OPEN.includes(u.status) ? 'medium' : u.status === 'done' ? 'online' : 'offline');

function useRemote(path: string) {
  const l = useLoad<any>(path, loadNetwork), { reload } = l;
  useRefresh(reload, !!l.data?.uses?.some((u: any) => OPEN.includes(u.status)));
  useFocusEffect(useCallback(() => { void reload(); }, [reload]));
  return l;
}

/** What this phone is paired with. Null while it is being read. */
function usePairings() {
  const [p, setP] = useState<Pairing[] | null>(null), [error, setError] = useState('');
  const read = useCallback(() => { pairings().then((v) => { setP(v); setError(''); }, () => { setP([]); setError('The pairings on this phone could not be read.'); }); }, []);
  useFocusEffect(read);
  return { pairs: p, error, read };
}

const Uses = ({ uses, host, open }: { uses: any[]; host?: boolean; open: (id: string) => void }) => <>{uses.map((u) => <Row key={u.id} title={title(u)} badge={badge(u)} stripe={stripe(u)} sub={u.reason} meta={meta(host && u.host, u.requested_by, ago(u.created_at))} onPress={() => open(u.id)} />)}</>;

const Old = () => <Page><Empty icon="cloud-upload-outline" title="Your server needs an update" text="It does not have remote control yet." /></Page>;

function Off({ d }: { d: any }) {
  return d.enabled ? (d.may_use ? null : <Text style={s.readonly}>Using it takes an admin account.</Text>) : <Notice tone="info" text="Remote control is switched off on this server. Whoever runs it can set REMOTE_CONTROL=true." />;
}

const Safe = () => <Text style={[s.muted, s.gap]}>Every use is approved by you and checked by the computer itself. The server only passes it on: it has no secret and no key, and can do nothing that the computer's own config does not list.</Text>;

// ---------------------------------------------------------------------------

export function RemoteScreen({ navigation }: ScreenProps<'Remote'>) {
  const { data: d, error, busy, reload } = useRemote('/remote'), { pairs, error: lost } = usePairings(), act = useAction(), [ask, setAsk] = useState<Ask | null>(null);
  if (d === false) return <Old />;
  const mine = (c: any) => pairs?.find((p) => p.id === c.id && c.offers.phones.includes(p.approver));
  // Commands with the same name on several computers that this phone is paired with.
  const shared: Record<string, { p: Pairing }[]> = {};
  for (const c of d?.computers || []) { const p = mine(c); if (p && c.online) for (const n of c.offers.commands) (shared[n] ??= []).push({ p }); }
  const several = Object.entries(shared).filter(([, l]) => l.length > 1);
  const bulk = (name: string, l: { p: Pairing }[]) => setAsk({ title: `Run ${name} on ${l.length} computers?`, text: l.map(({ p }) => p.host).join(', ') + '. What it does is written in the config of each.', confirm: 'Approve and run', input: 'Why', required: true,
    run: (reason) => act.run('bulk', async () => { const at = Date.now(); await call('POST', '/remote/actions', { reason, items: l.map(({ p }) => approve(p.secret, p.id, p.approver, 'run', name, at)) }); await reload(); }) });
  return <Page loading={!d || !pairs} error={error} busy={busy} onRefresh={() => void reload()}>{!d || !pairs ? null : <>
    <Off d={d} />{lost ? <Notice text={lost} /> : null}
    {d.computers.length ? <View style={s.stack}>{d.computers.map((c: any) => <Row key={c.id} title={c.hostname || 'Computer'} badge={mine(c) ? 'paired' : 'not_paired'} stripe={c.online ? 'online' : 'offline'}
      meta={meta(c.online ? 'online' : 'offline', c.offers.services.length && (c.offers.services.length === 1 ? '1 service' : c.offers.services.length + ' services'), c.offers.commands.length && (c.offers.commands.length === 1 ? '1 command' : c.offers.commands.length + ' commands'), c.offers.terminal && 'terminal', c.offers.tunnels.length && 'tunnels', c.offers.reboot && 'reboot')} onPress={() => navigation.push('RemoteComputer', { id: c.id })} />)}</View>
      : <Empty icon="terminal-outline" title="No computer allows it" text={'It is allowed in the config of an agent (version 1.6.0 or later), under "remote". Nothing here can switch it on.'} />}
    {d.may_use && several.length ? <Section title="On several computers">{several.map(([n, l]) => <Button key={n} title={`Run ${n} on ${l.length}`} kind="secondary" onPress={() => { act.setError(''); bulk(n, l); }} />)}</Section> : null}
    {d.uses.length ? <Section title="What was done"><Uses uses={d.uses} host open={(id) => navigation.push('RemoteUse', { id })} /></Section> : null}
    <Safe /><Confirm ask={ask} busy={act.busy === 'bulk'} error={act.error} onClose={() => setAsk(null)} />
  </>}</Page>;
}

// ---------------------------------------------------------------------------

function Pair({ c, done }: { c: any; done: () => void }) {
  const [host, setHost] = useState<string>(c.hostname), [secret, setSecret] = useState(''), [name, setName] = useState<string>(c.offers.phones[0] || ''), act = useAction();
  const bad = secret.trim() && !readSecret(secret) ? 'That is not a secret as the agent prints it: 32 letters and digits, in groups of four.' : '';
  const ok = !!readSecret(secret) && !!host.trim() && c.offers.phones.includes(name.trim());
  return <Section title="Pair this phone">
    {!c.offers.phones.length ? <Text style={s.text}>The agent's config lists no phone yet.</Text> : null}
    <Text style={s.text}>On that computer, make a secret and enter it in the agent's config under "remote", "approvers", with a name for this phone. Then restart the agent.</Text>
    <Text style={s.code} selectable>siemless-agent remote new-secret</Text>
    <Field label="Secret" value={secret} onChangeText={setSecret} secureTextEntry autoCapitalize="characters" error={bad} hint="It stays on this phone, in the Keychain." />
    <Field label="Name of this phone in the config" value={name} onChangeText={setName} error={name.trim() && !c.offers.phones.includes(name.trim()) ? 'The agent does not know that name.' : ''} />
    <Field label="Your name for this computer" value={host} onChangeText={setHost} hint="Shown whenever you approve something." />
    {act.error ? <Notice text={act.error} /> : null}
    <Button title="Pair" busy={!!act.busy} disabled={!ok} onPress={() => void act.run('pair', async () => { await pair({ id: c.id, host: host.trim().slice(0, 60), approver: name.trim(), secret: secret.trim() }); done(); })} />
  </Section>;
}

function Session({ c, d, reload }: { c: any; d: any; reload: () => Promise<any> }) {
  const [ask, setAsk] = useState<Ask | null>(null), [made, setMade] = useState<{ id: string; code: string } | null>(null), act = useAction();
  const use = made && d.uses.find((u: any) => u.id === made.id);
  useEffect(() => { if (use && use.status !== 'waiting') setMade(null); }, [use]);
  const lines = made ? [...(c.offers.terminal ? [`siemless-agent remote terminal NAME ${made.code}`] : []), ...c.offers.tunnels.map((t: string) => `siemless-agent remote tunnel NAME ${made.code} ${t}`)] : [];
  return <Section title={c.offers.terminal ? (c.offers.tunnels.length ? 'Terminal and tunnels' : 'Terminal') : 'Tunnels'}>
    <Text style={s.text}>These open on your own computer, with the key that is there. A code from here lets it connect once, within 5 minutes.</Text>
    {made ? <><Text style={s.muted}>Run one of these there. NAME is what you called this machine on it.</Text>{lines.map((l) => <Text key={l} style={s.code} selectable>{l}</Text>)}</>
      : <Button title="Make a code" kind="secondary" disabled={!c.online} onPress={() => { act.setError(''); setAsk({ title: 'Make a code for a session?', text: `It works only together with a key that ${c.hostname} knows.`, confirm: 'Make the code', input: 'Why', required: true,
        run: (reason) => act.run('code', async () => { setMade(await call('POST', '/remote/sessions', { endpoint_id: c.id, reason })); await reload(); }) }); }} />}
    <Confirm ask={ask} busy={!!act.busy} error={act.error} onClose={() => setAsk(null)} />
  </Section>;
}

export function RemoteComputerScreen({ route, navigation }: ScreenProps<'RemoteComputer'>) {
  const { id } = route.params, { session } = useMe();
  const { data: d, error, busy, reload } = useRemote('/remote?endpoint_id=' + encodeURIComponent(id)), { pairs, error: lost, read } = usePairings(), act = useAction(), [ask, setAsk] = useState<Ask | null>(null), [again, setAgain] = useState(false);
  if (d === false) return <Old />;
  const c = d?.computers[0], p = c && pairs?.find((x) => x.id === id), known = !!p && c.offers.phones.includes(p.approver);
  // What is shown here is what gets approved: the name from this phone, the action and the target.
  const go = (action: Action, target: string) => { act.setError(''); setAsk({ title: `${[DOES[action], target].filter(Boolean).join(' ')} on ${p!.host}?`, danger: action === 'reboot',
    text: (action === 'run' ? 'What this command does is written in the agent\'s config. ' : action === 'reboot' ? 'The machine restarts a minute later. Work that is not saved there is lost. ' : 'What uses this service is interrupted for a moment. ') + 'Approved with the secret on this phone, for this one use.',
    confirm: 'Approve', input: 'Why', required: true, run: (reason) => act.run('go', async () => { const r = await call('POST', '/remote/actions', { reason, items: [approve(p!.secret, id, p!.approver, action, target, Date.now())] }); await reload(); navigation.push('RemoteUse', { id: r.uses[0].id }); }) }); };
  const can = known && d?.may_use && c.online;
  return <Page loading={!d || !pairs} error={error} busy={busy} onRefresh={() => void reload()}>{!d || !pairs ? null : !c ? <Empty icon="terminal-outline" title="Not allowed" text="This computer's agent does not allow remote control." /> : <>
    <View style={s.badges}><Badge value={c.online ? 'online' : 'offline'} /><Badge value={known ? 'paired' : 'not_paired'} /></View>
    <Text style={s.title} accessibilityRole="header">{p?.host || c.hostname}</Text>
    {p && p.host !== c.hostname ? <Text style={s.muted}>The server calls it {c.hostname}.</Text> : null}
    <View style={s.gap}><Off d={d} /></View>{lost ? <Notice text={lost} /> : null}
    {!c.online ? <Text style={s.readonly}>It is offline. Approvals run out after 5 minutes, so nothing can be asked of it now.</Text> : null}
    {p && !known ? <Notice text={`The agent no longer knows the name "${p.approver}" of this phone.`} /> : null}
    {known ? <>
      {c.offers.services.length ? <Section title="Services">{c.offers.services.map((x: string) => <Row key={x} title={x} stripe="info" hint="Restart" meta="restart" onPress={can ? () => go('restart', x) : undefined} />)}</Section> : null}
      {c.offers.commands.length ? <Section title="Commands">{c.offers.commands.map((x: string) => <Row key={x} title={x} stripe="info" hint="Run" meta="run" onPress={can ? () => go('run', x) : undefined} />)}</Section> : null}
      {c.offers.reboot ? <Section title="Machine"><Button title="Reboot" kind="danger" disabled={!can} onPress={() => go('reboot', '')} /></Section> : null}</> : null}
    {d.may_use && (c.offers.terminal || c.offers.tunnels.length) && c.offers.computers.length ? <Session c={c} d={d} reload={reload} /> : null}
    {d.may_use && !session.demo && (!known || again) ? <Pair c={c} done={() => { setAgain(false); read(); }} /> : null}
    {d.uses.length ? <Section title="What was done here"><Uses uses={d.uses} open={(x) => navigation.push('RemoteUse', { id: x })} /></Section> : null}
    {p ? <View style={s.gap}><Link title="Remove the pairing" color={C.red} onPress={() => { act.setError(''); setAsk({ title: `Forget ${p.host}?`, text: 'This phone can then approve nothing there. Also remove it from the approvers in the agent\'s config.', confirm: 'Forget it', danger: true, run: () => act.run('forget', async () => { await pair({ id, secret: null }); read(); }) }); }} /></View> : null}
    <Safe /><Confirm ask={ask} busy={!!act.busy} error={act.error} onClose={() => setAsk(null)} />
  </>}</Page>;
}

export function RemoteUseScreen({ route }: ScreenProps<'RemoteUse'>) {
  const { canWrite } = useMe(), { data: d, error, busy, reload } = useRemote('/remote'), act = useAction();
  const u = d && d.uses.find((x: any) => x.id === route.params.id);
  if (d === false) return <Old />;
  const took = u?.began_at && u.ended_at ? days((new Date(u.ended_at).getTime() - new Date(u.began_at).getTime()) / 1000) : null;
  return <Page loading={!d} error={error} busy={busy} onRefresh={() => void reload()}>{!d ? null : !u ? <Empty icon="terminal-outline" title="Not among the latest" text="Only the last 50 uses are shown here." /> : <>
    <View style={s.badges}><Badge value={badge(u)} /></View>
    <Text style={s.title} accessibilityRole="header">{title(u)}</Text>
    <Text style={s.muted} accessibilityLiveRegion="polite">{u.status === 'waiting' ? 'Waiting for your computer to connect with the code.' : u.status === 'sent' ? 'Passed on. The agent asks for work every 15 seconds.' : u.status === 'running' ? 'Going on now.' : u.status === 'refused' ? 'The computer refused. Nothing was done.' : u.status === 'expired' ? 'Nobody answered in time.' : u.status === 'stopped' ? 'Stopped by ' + u.stopped_by + '.' : u.status === 'failed' ? 'It did not work.' : 'The computer reports that it is done.'}</Text>
    {act.error ? <View style={s.gap}><Notice text={act.error} /></View> : null}
    {canWrite && OPEN.includes(u.status) && (u.kind === 'session' || u.status === 'sent') ? <View style={s.gap}><Button title={u.kind === 'session' ? 'Stop the session' : 'Take it back'} kind="danger" busy={!!act.busy} onPress={() => void act.run('stop', async () => { await call('POST', `/remote/uses/${u.id}/stop`); await reload(); })} /></View> : null}
    {u.output.trim() ? <Section title={u.kind === 'session' ? 'How it ended' : 'What it said'}><Text style={s.code} selectable>{u.output.trim()}</Text></Section> : null}
    <Section title="Details"><Facts items={[['Computer', u.host], ['Asked for by', u.requested_by], ['Approved by', u.approver], ['Reason', u.reason], ['Asked', when(u.created_at)], ['Began', u.began_at && when(u.began_at)], ['Lasted', took], ['Transferred', u.kind === 'session' && u.transferred_kb ? (u.transferred_kb >= 1024 ? Math.round(u.transferred_kb / 1024) + ' MB' : u.transferred_kb + ' kB') : null]].map(([k, v]): [string, any] => [k as string, v === false ? null : v])} /></Section>
    {u.kind === 'session' ? <Text style={[s.muted, s.gap]}>What was typed and transferred is known only to the two ends. The server saw it encrypted.</Text> : null}
  </>}</Page>;
}

const s = StyleSheet.create({
  muted: { color: C.muted, fontSize: 14, lineHeight: 20, marginTop: 4 }, text: { color: C.white, fontSize: 15, lineHeight: 22 }, readonly: { color: C.amber, fontSize: 14, lineHeight: 20, marginTop: 8 }, gap: { marginTop: 16 }, stack: { gap: 10, marginTop: 12, marginBottom: 8 },
  title: { fontSize: 24, lineHeight: 30, fontWeight: '800', color: C.white, marginTop: 8 }, badges: { flexDirection: 'row', alignItems: 'center', gap: 12 },
  code: { fontFamily: MONO, color: C.yellow, fontSize: 13, padding: 12, borderWidth: 1, borderColor: C.line, backgroundColor: '#05060F' },
});
