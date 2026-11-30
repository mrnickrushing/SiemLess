import React, { useState } from 'react';
import { StyleSheet, Switch, Text, View } from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { dayText, expiry, installed, loadReleases, newerBuild, openStore, Release, RELEASES, Releases } from '../builds';
import { useAction, useLoad } from '../data';
import { checkForUpdate, downloadUpdate, Ota, restartApp, useAutoSetting, useOta } from '../ota';
import { ago, C, glow, MONO } from '../theme';
import { Button, Facts, Notice, Page, Panel, Section } from '../ui';

const STORE = { testflight: 'TestFlight', appstore: 'the App Store' } as const;

/** What to do first, then the two kinds of update, then what is installed. */
export function UpdatesScreen() {
  const ota = useOta(), act = useAction(), [auto, setAuto] = useAutoSetting();
  const { data, error, busy, reload } = useLoad<Releases>(RELEASES, loadReleases);
  const [asked, setAsked] = useState(false), [failed, setFailed] = useState(false);
  const newer = newerBuild(data), store = data?.store || 'testflight', ends = expiry(data);
  const check = () => act.run('check', async () => {
    setAsked(true); setFailed(false);
    await Promise.all([reload(), ota.enabled ? checkForUpdate().catch((e) => { setFailed(true); throw e; }) : null]);
  });
  const working = !!act.busy || ota.checking || ota.downloading;
  const s = status(ota, newer, failed || !!error, asked || !!ota.checked, data);
  const days = ends ? Math.ceil((ends.getTime() - Date.now()) / 86400000) : null;
  return <Page busy={busy || ota.checking} onRefresh={() => void check()}>
    <Panel style={p.hero} color={s.color}><Ionicons name={s.icon} size={34} color={s.color} /><Text style={[p.head, glow(s.color)]} accessibilityRole="header" accessibilityLiveRegion="polite">{s.title}</Text><Text style={p.sub}>{s.text}</Text></Panel>
    {act.error ? <View style={p.gap}><Notice text={act.error} /></View> : null}
    {ota.recovered ? <View style={p.gap}><Notice text="The last over-the-air update could not start, so the app went back to the version built into it." /></View> : null}

    <Section title="Over-the-air update"><Panel style={p.card}>
      {!ota.enabled ? <Text style={p.text}>Not available in this build of the app.</Text> : <>
        <Text style={p.title}>{ota.next ? ota.next.withdrawn ? 'Update withdrawn' : ota.next.ready ? 'Downloaded' : 'Available' : ota.builtIn ? 'Running the built-in version' : 'Running a downloaded update'}</Text>
        <Text style={p.text}>{ota.next?.withdrawn ? 'The update you are running was withdrawn. ' + (ota.next.ready ? 'Restart' : 'Download the change and restart') + ' to go back to the built-in version.' : 'Fixes and small changes. They install inside the app, without TestFlight or the App Store.'}</Text>
        {ota.next?.published ? <Text style={p.meta}>Published {ago(ota.next.published.toISOString())}</Text> : null}
        <Notes list={ota.next ? ota.next.notes : ota.notes} />
        {ota.downloading ? <Progress value={ota.progress} /> : null}
        <View style={p.buttons}>{ota.next?.ready ? <Button title={ota.next.withdrawn ? 'Restart to go back' : 'Restart to update'} busy={act.busy === 'restart'} disabled={working} onPress={() => void act.run('restart', restartApp)} />
          : ota.next ? <Button title="Download" busy={act.busy === 'download' || ota.downloading} disabled={working} onPress={() => void act.run('download', downloadUpdate)} />
            : <Button title="Check for updates" kind="secondary" busy={act.busy === 'check' || ota.checking} disabled={working} onPress={() => void check()} />}</View>
        <View style={p.toggle}><View style={{ flex: 1 }}><Text style={p.label}>Update automatically</Text><Text style={p.text}>Asks Expo's update service when the app opens, downloads in the background and installs the next time the app starts.</Text></View>
          <Switch value={!!auto} disabled={auto === null} onValueChange={(v) => void act.run('auto', () => setAuto(v))} accessibilityLabel="Update automatically" trackColor={{ true: C.pink, false: '#24304A' }} thumbColor={C.white} ios_backgroundColor="#24304A" /></View>
      </>}
    </Panel></Section>

    <Section title="App build"><Panel style={p.card} color={newer ? C.pink : C.cyan}>
      {newer ? <><Text style={p.title}>{name(newer)} is available</Text><Text style={p.text}>You have {name(installed)}. New builds come from {STORE[store]}.</Text><Notes list={newer.notes} /></>
        : <><Text style={p.title}>{installed.build ? name(installed) : 'Unknown build'}</Text><Text style={p.text}>{error ? 'Could not ask your server about newer builds.' : !data ? 'Asking your server about newer builds.' : !data.supported || !data.list.length ? `Your server does not list builds yet. ${cap(STORE[store])} shows whether there is a newer one.` : 'This is the newest build your server knows about.'}</Text></>}
      {days !== null && ends ? <Text style={[p.meta, days <= 14 && { color: C.amber }]}>{days > 0 ? `Your build stops working around ${ends.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' })}` : 'Your build has run out'}</Text> : null}
      <View style={p.buttons}><Button title={newer ? `Update in ${STORE[store]}` : `Open ${STORE[store]}`} kind={newer ? 'primary' : 'secondary'} onPress={() => void act.run('store', () => openStore(store))} /></View>
    </Panel></Section>

    {data?.list.length ? <Section title="Build history"><Panel style={p.card}>{data.list.slice(0, 10).map((r, i) => <View key={r.build} style={[p.release, i === 0 && { borderTopWidth: 0 }]}>
      <View style={p.releaseHead}><Text style={p.label}>{name(r)}</Text>{r.build === installed.build ? <Text style={p.here}>INSTALLED</Text> : null}</View>
      {r.date ? <Text style={p.meta}>{dayText(r.date)}</Text> : null}<Notes list={r.notes} /></View>)}</Panel></Section> : null}

    <Section title="Installed"><Facts items={[['Version', installed.version], ['Build', installed.build || ''], ['Code', !ota.enabled ? '' : ota.builtIn ? 'Built in' : 'Over-the-air update'], ['Update ID', ota.id.slice(0, 8)], ['Published', ota.published?.toLocaleString()], ['Channel', ota.channel], ['Runtime', ota.runtime.slice(0, 12)]]} /></Section>
  </Page>;
}

const cap = (t: string) => t.charAt(0).toUpperCase() + t.slice(1);
const name = (r: { version: string; build: number }) => `${r.version} (${r.build})`;

function status(o: Ota, newer: Release | null, failed: boolean, asked: boolean, data: Releases | null): { title: string; text: string; icon: any; color: string } {
  if (o.downloading) return { title: 'Downloading update', text: 'You can keep using the app.', icon: 'cloud-download-outline', color: C.cyan };
  if (o.next?.ready) return { title: 'Ready to install', text: 'Restart now, or it installs the next time the app starts.', icon: 'refresh-circle-outline', color: C.pink };
  if (newer) return { title: 'New build available', text: name(newer), icon: 'arrow-up-circle-outline', color: C.pink };
  if (o.next?.withdrawn) return { title: 'Update withdrawn', text: 'You can go back to the built-in version.', icon: 'arrow-undo-outline', color: C.amber };
  if (o.next) return { title: 'Update available', text: 'It downloads inside the app.', icon: 'cloud-download-outline', color: C.pink };
  if (o.checking) return { title: 'Checking for updates', text: 'This takes a moment.', icon: 'sync-outline', color: C.cyan };
  if (failed) return { title: 'Could not check', text: 'Pull down to try again.', icon: 'cloud-offline-outline', color: C.amber };
  if (!data || (o.enabled && !asked)) return { title: 'Not checked yet', text: 'Check for updates to see if there is something new.', icon: 'help-circle-outline', color: C.cyan };
  // Only claims what was looked at: a server without the list cannot say anything about builds.
  if (!data.supported || !data.list.length) return { title: o.enabled ? 'No over-the-air update' : 'Not known', text: 'Look in TestFlight for new builds.', icon: 'information-circle-outline', color: C.cyan };
  return { title: 'Up to date', text: o.checked ? `Checked ${ago(o.checked.toISOString())}` : 'Nothing new.', icon: 'checkmark-circle-outline', color: C.green };
}

function Notes({ list }: { list: string[] }) {
  return list.length ? <View style={p.notes}>{list.map((t, i) => <View key={i} style={p.note}><Text style={p.dash}>›</Text><Text style={p.noteText}>{t}</Text></View>)}</View> : null;
}

function Progress({ value }: { value?: number }) {
  const pct = typeof value === 'number' ? Math.round(Math.min(1, Math.max(0, value)) * 100) : null;
  return <View style={p.progress} accessible accessibilityRole="progressbar" accessibilityLabel="Download" accessibilityValue={pct === null ? undefined : { min: 0, max: 100, now: pct }}>
    <View style={p.track}><View style={[p.fill, { width: `${pct ?? 15}%` }]} /></View><Text style={p.pct}>{pct === null ? '' : pct + '%'}</Text></View>;
}

const p = StyleSheet.create({
  gap: { marginTop: 14 },
  hero: { alignItems: 'center', paddingVertical: 26, paddingHorizontal: 20 }, head: { color: C.white, fontSize: 24, fontWeight: '800', marginTop: 10, textAlign: 'center' }, sub: { color: C.muted, fontSize: 14, lineHeight: 20, marginTop: 6, textAlign: 'center' },
  card: { padding: 16 }, title: { color: C.white, fontSize: 17, fontWeight: '700' }, label: { color: C.white, fontSize: 16, fontWeight: '700' }, text: { color: C.muted, fontSize: 13, lineHeight: 19, marginTop: 4 }, meta: { fontFamily: MONO, color: C.muted, fontSize: 12, marginTop: 8 },
  buttons: { marginTop: 16 }, toggle: { flexDirection: 'row', alignItems: 'center', gap: 14, marginTop: 18, paddingTop: 16, borderTopWidth: 1, borderTopColor: C.line },
  notes: { marginTop: 10, gap: 5 }, note: { flexDirection: 'row', gap: 8 }, dash: { color: C.pink, fontSize: 15, lineHeight: 20 }, noteText: { flex: 1, color: C.white, fontSize: 14, lineHeight: 20 },
  release: { paddingVertical: 14, borderTopWidth: 1, borderTopColor: C.line }, releaseHead: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between' }, here: { fontFamily: MONO, fontSize: 11, color: C.green, borderWidth: 1, borderColor: C.green + '66', paddingHorizontal: 7, paddingVertical: 2 },
  progress: { flexDirection: 'row', alignItems: 'center', gap: 10, marginTop: 14 }, track: { flex: 1, height: 8, backgroundColor: '#1A2438' }, fill: { height: 8, backgroundColor: C.cyan }, pct: { minWidth: 40, textAlign: 'right', color: C.white, fontSize: 13, fontVariant: ['tabular-nums'] },
});
