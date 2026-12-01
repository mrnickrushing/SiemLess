import React, { useCallback, useState } from 'react';
import { Pressable, RefreshControl, ScrollView, StyleSheet, Text, View } from 'react-native';
import { useFocusEffect } from '@react-navigation/native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { Ionicons } from '@expo/vector-icons';
import { loadReleases, newerBuild, RELEASES, Releases } from '../builds';
import { useLoad, useMe } from '../data';
import { Routes, useNav } from '../nav';
import { useOta } from '../ota';
import { C, glow, MONO, severityColor } from '../theme';
import { Backdrop, Brand, Loading, Notice, Panel } from '../ui';
import { Alerts, Cases, Search, usePending } from './lists';

type Tab = 'Overview' | 'Alerts' | 'Cases' | 'Search' | 'More';
const ICONS = { Overview: 'grid-outline', Alerts: 'pulse-outline', Cases: 'briefcase-outline', Search: 'search-outline', More: 'ellipsis-horizontal' } as const;

export function Home() {
  const { session, openAccount } = useMe();
  const [tab, setTab] = useState<Tab>('Overview'), [seen, setSeen] = useState<Tab[]>(['Overview']);
  const pending = usePending(), news = useNews();
  useFocusEffect(useCallback(() => { void pending.reload(); }, [pending.reload]));
  const go = (t: Tab) => { setTab(t); setSeen((v) => (v.includes(t) ? v : [...v, t])); };
  // Tabs stay mounted once opened, so filters and scroll position survive switching.
  const body: Record<Tab, React.ReactNode> = { Overview: <Overview pending={pending.count} go={go} />, Alerts: <Alerts />, Cases: <Cases />, Search: <Search />, More: <More pending={pending.count} news={news} /> };
  return <SafeAreaView style={h.safe} edges={['top', 'left', 'right']}><Backdrop />
    <View style={h.top}><Brand /><View style={h.right}>{session.demo ? <View style={h.demo}><Text style={h.demoText}>Demo</Text></View> : null}<Pressable onPress={openAccount} style={h.icon} accessibilityRole="button" accessibilityLabel="Account"><Ionicons name="person-circle-outline" size={27} color={C.muted} /></Pressable></View></View>
    <View style={h.fill}><Text style={h.page} accessibilityRole="header">{tab}</Text>
      {seen.map((t) => <View key={t} style={[h.fill, t !== tab && { display: 'none' }]}>{body[t]}</View>)}</View>
    <SafeAreaView edges={['bottom']} style={h.bar}>{(Object.keys(ICONS) as Tab[]).map((t) => <Pressable key={t} onPress={() => go(t)} style={h.tab} accessibilityRole="tab" accessibilityLabel={t} accessibilityState={{ selected: tab === t }}>
      <View><Ionicons name={ICONS[t]} size={22} color={tab === t ? C.cyan : C.muted} />{t === 'More' && (pending.count || news) ? <View style={h.dot} /> : null}</View><Text style={[h.tabText, tab === t && { color: C.cyan, ...glow(C.cyan, 8) }]}>{t}</Text></Pressable>)}</SafeAreaView>
  </SafeAreaView>;
}

function Metric({ label, value, icon, color = C.cyan, onPress }: { label: string; value: any; icon: any; color?: string; onPress?: () => void }) {
  const text = typeof value === 'number' ? value.toLocaleString() : '—';
  return <Pressable disabled={!onPress} onPress={onPress} style={h.metric} accessibilityRole={onPress ? 'button' : undefined} accessibilityLabel={label + ', ' + text}>
    <Panel color={color} style={h.metricBox}><Ionicons name={icon} size={20} color={color} /><Text style={[h.metricValue, glow(color)]}>{text}</Text><Text style={h.metricLabel}>{label}</Text></Panel></Pressable>;
}

function Overview({ pending, go }: { pending: number | null; go: (t: Tab) => void }) {
  const nav = useNav(), { data: d, error, busy, reload } = useLoad('/stats/overview');
  const today = Object.entries((d?.severity_distribution_today || {}) as Record<string, number>);
  const order = ['critical', 'high', 'medium', 'low', 'info'], rank = (k: string) => (order.indexOf(k) + 1 || 99);
  const sorted = today.sort((x, y) => rank(x[0]) - rank(y[0])), max = Math.max(1, ...today.map(([, n]) => Number(n)));
  return <ScrollView contentContainerStyle={h.content} refreshControl={<RefreshControl refreshing={busy && !!d} tintColor={C.cyan} onRefresh={() => void reload()} />}>
    {error ? <Pressable onPress={() => void reload()} accessibilityRole="button" accessibilityLabel={error + ' Try again'}><Notice text={error + ' Tap to try again.'} /></Pressable> : null}
    {!d ? error ? null : <Loading /> : <>
      {pending ? <Pressable onPress={() => nav.push('Approvals')} accessibilityRole="button" accessibilityLabel={pending + ' waiting for approval'}><Panel color={C.yellow} style={h.banner}><Ionicons name="hand-left-outline" size={22} color={C.yellow} /><Text style={h.bannerText}>{pending === 1 ? '1 response action is waiting for approval' : pending + ' response actions are waiting for approval'}</Text><Ionicons name="chevron-forward" size={18} color={C.muted} /></Panel></Pressable> : null}
      <View style={h.metrics}>
        <Metric label="Open alerts" value={d.open_alerts} icon="pulse" color={C.pink} onPress={() => go('Alerts')} />
        <Metric label="Events today" value={d.events_today} icon="stats-chart" onPress={() => go('Search')} />
        <Metric label="Critical, last hour" value={d.critical_events_last_hour} icon="warning" color={C.amber} />
        <Metric label="Active rules" value={d.rules?.enabled} icon="shield-checkmark" color={C.green} />
      </View>
      {sorted.length ? <Panel style={h.card}><Text style={h.cardTitle}>Events by severity today</Text>{sorted.map(([k, n]) => <View key={k} style={h.barRow} accessible accessibilityLabel={k + ', ' + n}><Text style={h.barLabel}>{k}</Text><View style={h.track}><View style={[h.barFill, { width: `${Math.max(2, (Number(n) / max) * 100)}%`, backgroundColor: severityColor(k) }]} /></View><Text style={h.barValue}>{Number(n).toLocaleString()}</Text></View>)}</Panel> : null}
      {d.top_source_ips?.length ? <Panel style={h.card} color={C.pink}><Text style={h.cardTitle}>Top sources today</Text>{d.top_source_ips.map((r: any) => <View key={r.ip} style={h.ipRow}><Text style={h.ip}>{r.ip}</Text><Text style={h.barValue}>{Number(r.count).toLocaleString()}</Text></View>)}</Panel> : null}
      <Text style={h.foot}>{Number(d.total_events || 0).toLocaleString()} events stored · updated {d.generated_at ? new Date(d.generated_at).toLocaleTimeString() : 'just now'}</Text>
    </>}
  </ScrollView>;
}

/** What the Updates row says when there is something to do; empty otherwise. */
function useNews(): string {
  const ota = useOta(), { data, reload } = useLoad<Releases>(RELEASES, loadReleases), newer = newerBuild(data);
  useFocusEffect(useCallback(() => { void reload(); }, [reload]));
  return ota.next?.ready ? 'Restart to install an update' : newer ? `${newer.version} (${newer.build}) is available` : ota.next ? 'An update is available' : '';
}

type Plain = 'PhoneScan' | 'Approvals' | 'TriageList' | 'Assets' | 'Network' | 'Sources' | 'Notifications' | 'Updates';
function More({ pending, news }: { pending: number | null; news: string }) {
  const nav = useNav(), { session, openAccount } = useMe();
  const items: [keyof Routes & Plain, string, string, any][] = [
    ['Approvals', 'Approvals', pending ? pending + ' waiting' : 'Response actions that need a person', 'hand-left-outline'],
    ['TriageList', 'AI triage', 'Draft reports to review', 'sparkles-outline'],
    ['Network', 'Network', 'Devices, scans and tools', 'git-network-outline'],
    ['PhoneScan', 'Scan with this phone', 'Any Wi-Fi you are on', 'wifi-outline'],
    ['Assets', 'Assets', 'Hosts, software and vulnerabilities', 'desktop-outline'],
    // The demo's read-only session may not read connector configuration.
    ...(session.demo ? [] : [['Sources', 'Sources', 'State of your cloud connectors', 'server-outline'] as [Plain, string, string, any]]),
  ];
  const settings: typeof items = [
    ['Notifications', 'Notifications', 'What rings on this device', 'notifications-outline'],
    ['Updates', 'Updates', news || 'App builds and over-the-air updates', 'cloud-download-outline'],
  ];
  return <ScrollView contentContainerStyle={h.content}>{items.map(([to, title, text, icon]) => <Item key={to} title={title} text={text} icon={icon} hot={to === 'Approvals' && !!pending} onPress={() => nav.push(to)} />)}
    <Text style={h.group} accessibilityRole="header">Settings</Text>
    {settings.map(([to, title, text, icon]) => <Item key={to} title={title} text={text} icon={icon} hot={to === 'Updates' && !!news} onPress={() => nav.push(to)} />)}
    <Item title="Account" text={session.demo ? 'Leave the demo' : session.username} icon="person-circle-outline" onPress={openAccount} /></ScrollView>;
}

function Item({ title, text, icon, hot, onPress }: { title: string; text: string; icon: any; hot?: boolean; onPress: () => void }) {
  return <Pressable onPress={onPress} style={({ pressed }) => [h.item, pressed && { opacity: 0.7 }]} accessibilityRole="button" accessibilityLabel={title + ', ' + text}>
    <Ionicons name={icon} size={24} color={hot ? C.yellow : C.cyan} /><View style={h.itemBody}><Text style={h.itemTitle}>{title}</Text><Text style={[h.itemText, hot && { color: C.yellow }]} numberOfLines={1}>{text}</Text></View><Ionicons name="chevron-forward" size={18} color={C.muted} /></Pressable>;
}

const h = StyleSheet.create({
  safe: { flex: 1, backgroundColor: C.bg }, fill: { flex: 1, width: '100%', maxWidth: 900, alignSelf: 'center' },
  top: { height: 58, paddingLeft: 20, paddingRight: 12, flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', borderBottomWidth: 1, borderBottomColor: '#192234' }, right: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  icon: { width: 44, height: 44, alignItems: 'center', justifyContent: 'center' }, demo: { borderWidth: 1, borderColor: C.amber + '66', paddingHorizontal: 9, paddingVertical: 3 }, demoText: { fontFamily: MONO, fontSize: 12, color: C.amber },
  page: { fontSize: 30, fontWeight: '800', color: C.white, letterSpacing: -0.3, paddingHorizontal: 20, paddingTop: 18, paddingBottom: 14, ...glow(C.pink, 14) },
  content: { paddingHorizontal: 18, paddingBottom: 28, gap: 12, flexGrow: 1 },
  banner: { flexDirection: 'row', alignItems: 'center', gap: 12, padding: 16, minHeight: 56 }, bannerText: { flex: 1, color: C.white, fontSize: 15, lineHeight: 20, fontWeight: '600' },
  metrics: { flexDirection: 'row', flexWrap: 'wrap', gap: 12 }, metric: { flexGrow: 1, flexBasis: '44%' }, metricBox: { minHeight: 116, padding: 16 }, metricValue: { fontFamily: MONO, fontSize: 27, fontWeight: '700', color: C.white, marginTop: 10 }, metricLabel: { fontSize: 13, color: C.muted, marginTop: 2 },
  card: { paddingHorizontal: 16, paddingVertical: 6 }, cardTitle: { fontFamily: MONO, color: C.cyan, fontSize: 14, paddingVertical: 10 },
  barRow: { flexDirection: 'row', alignItems: 'center', minHeight: 34, gap: 10 }, barLabel: { width: 64, color: C.muted, fontSize: 13, textTransform: 'capitalize' }, track: { flex: 1, height: 8, backgroundColor: '#1A2438', overflow: 'hidden' }, barFill: { height: 8 }, barValue: { minWidth: 52, textAlign: 'right', color: C.white, fontSize: 13, fontVariant: ['tabular-nums'] },
  ipRow: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', minHeight: 40 }, ip: { fontFamily: MONO, color: C.white, fontSize: 14, fontVariant: ['tabular-nums'] }, foot: { color: C.muted, fontSize: 12, textAlign: 'center', marginTop: 6 },
  group: { fontFamily: MONO, color: C.cyan, fontSize: 14, marginTop: 12 },
  item: { flexDirection: 'row', alignItems: 'center', gap: 14, minHeight: 68, paddingHorizontal: 16, paddingVertical: 12, borderWidth: 1, borderColor: C.line, backgroundColor: C.panel }, itemBody: { flex: 1 }, itemTitle: { color: C.white, fontSize: 16, fontWeight: '700' }, itemText: { color: C.muted, fontSize: 13, marginTop: 3 },
  bar: { borderTopWidth: 1, borderTopColor: C.pink + '88', backgroundColor: '#070914', flexDirection: 'row', justifyContent: 'space-around', paddingTop: 6 }, tab: { flex: 1, minHeight: 52, alignItems: 'center', justifyContent: 'center', gap: 3 }, tabText: { fontFamily: MONO, fontSize: 11, color: C.muted },
  dot: { position: 'absolute', right: -6, top: -2, width: 8, height: 8, borderRadius: 4, backgroundColor: C.yellow },
});
