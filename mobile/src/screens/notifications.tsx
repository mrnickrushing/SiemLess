import React, { useCallback, useEffect, useState } from 'react';
import { AppState, Linking, StyleSheet, Switch, Text, View } from 'react-native';
import { call, useAction, useLoad, useMe } from '../data';
import { DEFAULTS, permission, Prefs, pushState, PushState, requestPermission, saveDevice } from '../push';
import { C, MONO } from '../theme';
import { Button, Chips, Notice, Page, Panel, Section } from '../ui';

const LEVELS = [['critical', 'Critical'], ['high', 'High and up'], ['medium', 'Medium and up'], ['low', 'All']] as const;

/** Delivery status first, then what rings, then a test. */
export function NotificationsScreen() {
  const { session, canWrite } = useMe();
  const { data, setData, error, busy, reload } = useLoad<PushState>(session.demo ? null : '/push', pushState);
  const act = useAction();
  const [allowed, setAllowed] = useState<'granted' | 'denied' | 'ask'>('ask'), [sent, setSent] = useState(false);
  const check = useCallback(() => { void permission().then(setAllowed).catch(() => undefined); }, []);
  useEffect(() => { check(); const sub = AppState.addEventListener('change', (st) => { if (st === 'active') check(); }); return () => sub.remove(); }, [check]); // back from Settings
  const save = (prefs: Prefs) => act.run('save', async () => { setSent(false); setData(await saveDevice(prefs, data?.provider)); });
  const toggle = (on: boolean) => act.run('toggle', async () => {
    setSent(false);
    if (!on) { await call('DELETE', '/push/device'); setData((d) => d && { ...d, device: null }); return; }
    const ok = await requestPermission();
    check();
    if (!ok) throw new Error('Notifications are turned off for SiemLess in iOS Settings.');
    setData(await saveDevice(DEFAULTS, data?.provider));
  });
  if (session.demo) return <Page><Notice tone="info" text="The demo does not send notifications. Sign in to your own server to turn them on." /></Page>;
  const d = data?.device;
  return <Page loading={!data} error={error} busy={busy} onRefresh={() => void reload()}>{data ? !data.supported ? <Notice tone="info" text="This server does not support notifications yet. Ask its administrator to update it." />
    : !data.enabled ? <Notice tone="info" text="This server is not set up to send notifications. Its administrator can turn them on." />
    : <>
      {act.error ? <Notice text={act.error} /> : null}
      <Panel style={n.card}><Toggle title="Notifications on this device" text={d ? allowed === 'granted' ? 'On' : 'Registered, but blocked in iOS Settings' : 'Off'} value={!!d} disabled={!!act.busy} onChange={(v) => void toggle(v)} /></Panel>
      {allowed === 'denied' ? <View style={n.gap}><Notice text="iOS is blocking notifications from SiemLess." /><Button title="Open iOS Settings" kind="secondary" onPress={() => void Linking.openSettings()} /></View> : null}
      {d ? <>
        <Section title="Alerts"><View style={n.bleed}><Chips label="Alert severity" options={LEVELS} value={d.min_severity} onChange={(v) => { if (!act.busy) void save({ ...d, min_severity: v }); }} /></View></Section>
        <Section title="More"><Panel style={n.card}>
          {canWrite ? <Toggle title="Approval requests" text="When a response action is waiting for a decision" value={d.approvals} disabled={!!act.busy} onChange={(v) => void save({ ...d, approvals: v })} /> : null}
          <Toggle title="Show details" text={`Include the alert's title. It passes through ${data.provider === 'expo' ? 'Expo and Apple' : 'Apple'} and can appear on your lock screen.`} value={d.show_details} disabled={!!act.busy} onChange={(v) => void save({ ...d, show_details: v })} last />
        </Panel></Section>
        <View style={n.gap}>{sent ? <Notice tone="info" text="Sent. It should arrive in a few seconds." /> : null}
          <Button title="Send a test" kind="secondary" busy={act.busy === 'test'} disabled={!!act.busy} onPress={() => void act.run('test', async () => { await call('POST', '/push/test'); setSent(true); })} /></View>
        <Text style={n.foot}>At most 20 notifications in 10 minutes. Signing out stops them.</Text>
      </> : null}
    </> : null}</Page>;
}

function Toggle({ title, text, value, onChange, disabled, last = true }: { title: string; text: string; value: boolean; onChange: (v: boolean) => void; disabled?: boolean; last?: boolean }) {
  return <View style={[n.row, !last && n.line]}><View style={{ flex: 1 }}><Text style={n.title}>{title}</Text><Text style={n.text}>{text}</Text></View>
    <Switch value={value} onValueChange={onChange} disabled={disabled} accessibilityLabel={title} trackColor={{ true: C.pink, false: '#24304A' }} thumbColor={C.white} ios_backgroundColor="#24304A" /></View>;
}

const n = StyleSheet.create({
  card: { paddingHorizontal: 16 }, row: { flexDirection: 'row', alignItems: 'center', gap: 14, paddingVertical: 14, minHeight: 64 }, line: { borderBottomWidth: 1, borderBottomColor: C.line },
  title: { color: C.white, fontSize: 16, fontWeight: '700' }, text: { color: C.muted, fontSize: 13, lineHeight: 18, marginTop: 3 }, gap: { marginTop: 22 }, bleed: { marginHorizontal: -18 }, foot: { fontFamily: MONO, color: C.muted, fontSize: 12, lineHeight: 18, textAlign: 'center', marginTop: 20 },
});
