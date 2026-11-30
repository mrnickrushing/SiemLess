import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ActivityIndicator, FlatList, Modal, Pressable, RefreshControl, ScrollView, StatusBar, StyleSheet, Text, View } from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';
import { Ionicons } from '@expo/vector-icons';
import { get, restore, Session, SessionExpired, signOut } from './api';
import { Account } from './account';
import { Auth } from './auth';
import { ago, C, glow, MONO, severityColor } from './theme';
import { Backdrop, Brand, Notice, Panel } from './ui';

type Tab = 'Overview' | 'Alerts' | 'Cases' | 'Sources';
const SEVERITIES = ['all', 'critical', 'high', 'medium', 'low'] as const;
const ICONS = { Overview: 'grid-outline', Alerts: 'pulse-outline', Cases: 'briefcase-outline', Sources: 'server-outline' } as const;

function pathFor(tab: Tab, severity: string): string {
  if (tab === 'Overview') return '/stats/overview';
  if (tab === 'Alerts') return '/alerts?page=1&page_size=50' + (severity === 'all' ? '' : '&severity=' + severity);
  return tab === 'Cases' ? '/cases?page=1&page_size=50' : '/connectors';
}

export default function App() {
  const [session, setSession] = useState<Session | null>(null), [ready, setReady] = useState(false), [exit, setExit] = useState<{ notice?: string; start?: 'welcome' | 'signin' }>({});
  useEffect(() => { restore().then(setSession).finally(() => setReady(true)); }, []);
  const enter = useCallback((next: Session) => { setExit({}); setSession(next); }, []);
  const ended = useCallback((notice: string, start: 'welcome' | 'signin' = notice ? 'signin' : 'welcome') => { setExit({ notice, start }); setSession(null); }, []);
  // Keyed by account, so nothing from one session can stay on screen for the next.
  return <SafeAreaProvider style={{ backgroundColor: C.bg }}><StatusBar barStyle="light-content" />
    {!ready ? <View style={[s.safe, s.center]}><ActivityIndicator color={C.cyan} /></View>
      : session ? <Main key={session.api_url + session.username} session={session} onEnded={ended} />
        : <Auth onDone={enter} notice={exit.notice || undefined} start={exit.start} />}
  </SafeAreaProvider>;
}

function Main({ session, onEnded }: { session: Session; onEnded: (message: string, start?: 'welcome') => void }) {
  const [tab, setTab] = useState<Tab>('Overview'), [severity, setSeverity] = useState<string>('all'), [account, setAccount] = useState(false);
  const [data, setData] = useState<Record<string, any>>({}), [busy, setBusy] = useState(false), [error, setError] = useState('');
  const [item, setItem] = useState<any>(null), [detail, setDetail] = useState<any>(null);
  const seq = useRef(0), open = useRef<any>(null);
  const path = pathFor(tab, severity), payload = data[path];
  const load = useCallback(async () => {
    const id = ++seq.current;
    setBusy(true); setError('');
    try {
      const result = await get(path);
      if (id === seq.current) setData((old) => ({ ...old, [path]: result }));
    } catch (e: any) {
      if (id !== seq.current) return;
      if (e instanceof SessionExpired) onEnded(e.message); else setError(e?.message || 'Could not load this.');
    } finally { if (id === seq.current) setBusy(false); }
  }, [path, onEnded]);
  useEffect(() => { void load(); }, [load]);
  useEffect(() => () => { seq.current++; open.current = null; }, []);
  const show = async (next: any) => {
    open.current = next; setItem(next); setDetail(next);
    if (tab !== 'Cases') return;
    try { const full = await get('/cases/' + encodeURIComponent(next.id)); if (open.current === next) setDetail(full); } catch (e: any) { if (e instanceof SessionExpired) onEnded(e.message); }
  };
  const close = () => { open.current = null; setItem(null); };
  const leave = () => { setAccount(false); void signOut(); onEnded(''); };
  // The demo's read-only session may not read connector configuration.
  const tabs = (['Overview', 'Alerts', 'Cases', 'Sources'] as Tab[]).filter((t) => !(session.demo && t === 'Sources'));
  const rows: any[] = Array.isArray(payload) ? payload : payload?.items || [];
  const refresh = <RefreshControl refreshing={busy && !!payload} tintColor={C.cyan} onRefresh={() => void load()} />;
  return <SafeAreaView style={s.safe} edges={['top', 'left', 'right']}><Backdrop />
    <View style={s.top}><Brand /><Pressable onPress={() => setAccount(true)} style={s.icon} accessibilityRole="button" accessibilityLabel="Account"><Ionicons name="person-circle-outline" size={27} color={C.muted} /></Pressable></View>
    <View style={s.fill}>
      <View style={s.head}><Text style={s.page} accessibilityRole="header">{tab}</Text><Status error={!!error} busy={busy} demo={!!session.demo} /></View>
      {tab === 'Alerts' ? <View><ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={s.chips}>{SEVERITIES.map((v) => <Pressable key={v} onPress={() => setSeverity(v)} style={[s.chip, severity === v && s.chipOn]} accessibilityRole="button" accessibilityState={{ selected: severity === v }}><Text style={[s.chipText, severity === v && { color: C.bg }]}>{v[0].toUpperCase() + v.slice(1)}</Text></Pressable>)}</ScrollView></View> : null}
      {error ? <Pressable onPress={() => void load()} style={s.pad} accessibilityRole="button" accessibilityLabel={error + ' Try again'}><Notice text={error + ' Tap to try again.'} /></Pressable> : null}
      {tab === 'Overview'
        ? <ScrollView contentContainerStyle={s.content} refreshControl={refresh}>{payload ? <Overview d={payload} onAlerts={() => setTab('Alerts')} /> : error ? null : <Loading />}</ScrollView>
        : <FlatList key={tab} data={rows} keyExtractor={(row, i) => String(row.id || i)} contentContainerStyle={s.content} refreshControl={refresh}
          renderItem={({ item: row }) => <Record row={row} onPress={() => void show(row)} />}
          ListEmptyComponent={payload ? <Empty tab={tab} filtered={tab === 'Alerts' && severity !== 'all'} /> : error ? undefined : <Loading />} />}
    </View>
    <SafeAreaView edges={['bottom']} style={s.bar}>{tabs.map((t) => <Pressable key={t} onPress={() => setTab(t)} style={s.tab} accessibilityRole="tab" accessibilityLabel={t} accessibilityState={{ selected: tab === t }}><Ionicons name={ICONS[t]} size={22} color={tab === t ? C.cyan : C.muted} /><Text style={[s.tabText, tab === t && { color: C.cyan }]}>{t}</Text></Pressable>)}</SafeAreaView>
    <Detail visible={!!item} tab={tab} d={detail} onClose={close} />
    <Account visible={account} session={session} onClose={() => setAccount(false)} onSignOut={leave} onEnded={(m, start) => { setAccount(false); onEnded(m, start); }} />
  </SafeAreaView>;
}

function Status({ error, busy, demo }: { error: boolean; busy: boolean; demo: boolean }) {
  const color = error ? C.red : demo ? C.amber : C.green;
  return <View style={[s.status, { borderColor: color + '55' }]}><View style={[s.dot, { backgroundColor: color }]} /><Text style={[s.statusText, { color }]}>{error ? 'Not updated' : busy ? 'Updating' : demo ? 'Demo' : 'Live'}</Text></View>;
}

function Loading() { return <View style={s.empty}><ActivityIndicator color={C.cyan} /></View>; }

function Empty({ tab, filtered }: { tab: Tab; filtered: boolean }) {
  return <View style={s.empty}><Ionicons name={tab === 'Alerts' ? 'shield-checkmark-outline' : 'file-tray-outline'} size={36} color={C.cyan} />
    <Text style={s.emptyTitle}>{filtered ? 'No alerts with this severity' : 'No ' + tab.toLowerCase() + ' yet'}</Text>
    <Text style={s.emptyText}>{filtered ? 'Choose another severity to see more.' : tab === 'Sources' ? 'Add cloud sources in the web console.' : 'Pull down to check again.'}</Text></View>;
}

function Metric({ label, value, icon, color = C.cyan, onPress }: { label: string; value: any; icon: any; color?: string; onPress?: () => void }) {
  const text = typeof value === 'number' ? value.toLocaleString() : '—';
  return <Pressable disabled={!onPress} onPress={onPress} style={s.metric} accessibilityRole={onPress ? 'button' : undefined} accessibilityLabel={label + ', ' + text}>
    <Panel color={color} style={s.metricBox}><Ionicons name={icon} size={20} color={color} /><Text style={[s.metricValue, glow(color)]}>{text}</Text><Text style={s.metricLabel}>{label}</Text></Panel></Pressable>;
}

function Overview({ d, onAlerts }: { d: any; onAlerts: () => void }) {
  const today = Object.entries((d.severity_distribution_today || {}) as Record<string, number>);
  const order = ['critical', 'high', 'medium', 'low', 'info'], rank = (k: string) => (order.indexOf(k) + 1 || 99);
  const sorted = today.sort((x, y) => rank(x[0]) - rank(y[0])), max = Math.max(1, ...today.map(([, n]) => Number(n)));
  return <>
    <View style={s.metrics}>
      <Metric label="Open alerts" value={d.open_alerts} icon="pulse" color={C.pink} onPress={onAlerts} />
      <Metric label="Events today" value={d.events_today} icon="stats-chart" />
      <Metric label="Critical, last hour" value={d.critical_events_last_hour} icon="warning" color={C.amber} />
      <Metric label="Active rules" value={d.rules?.enabled} icon="shield-checkmark" color={C.green} />
    </View>
    {sorted.length ? <Panel style={s.card}><Text style={s.cardTitle}>Events by severity today</Text>{sorted.map(([k, n]) => <View key={k} style={s.barRow} accessibilityLabel={k + ', ' + n}><Text style={s.barLabel}>{k}</Text><View style={s.track}><View style={[s.barFill, { width: `${Math.max(2, (Number(n) / max) * 100)}%`, backgroundColor: severityColor(k) }]} /></View><Text style={s.barValue}>{Number(n).toLocaleString()}</Text></View>)}</Panel> : null}
    {d.top_source_ips?.length ? <Panel style={s.card} color={C.pink}><Text style={s.cardTitle}>Top sources today</Text>{d.top_source_ips.map((r: any) => <View key={r.ip} style={s.ipRow}><Text style={s.ip}>{r.ip}</Text><Text style={s.barValue}>{Number(r.count).toLocaleString()}</Text></View>)}</Panel> : null}
    <Text style={s.foot}>{Number(d.total_events || 0).toLocaleString()} events stored · updated {d.generated_at ? new Date(d.generated_at).toLocaleTimeString() : 'just now'}</Text>
  </>;
}

const UUID = / [0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/g; // noise in a two-line summary
const level = (r: any) => String(r?.severity || r?.health_status || r?.status || 'info').toLowerCase();
const words = (v: string) => { const t = v.replace(/_/g, ' '); return t.charAt(0).toUpperCase() + t.slice(1); };

function Badge({ value }: { value: string }) {
  const color = severityColor(value);
  return <View style={[s.badge, { borderColor: color + '66' }]}><Text style={[s.badgeText, { color }]}>{words(value)}</Text></View>;
}

function Record({ row, onPress }: { row: any; onPress: () => void }) {
  const title = row.title || row.name || words(row.connector_type || 'Record');
  const sub = row.last_error || row.description || (row.connector_type ? words(row.connector_type) : '');
  const meta = [row.severity && row.status ? words(row.status) : '', row.created_at ? ago(row.created_at) : '', row.hit_count > 1 ? row.hit_count + ' hits' : '', row.events_ingested_total != null ? Number(row.events_ingested_total).toLocaleString() + ' events' : ''].filter(Boolean).join(' · ');
  return <Pressable onPress={onPress} style={({ pressed }) => [s.record, pressed && { opacity: 0.7 }]} accessibilityRole="button" accessibilityLabel={'View ' + title}>
    <View style={[s.stripe, { backgroundColor: severityColor(level(row)) }]} /><View style={s.recordBody}>
      <View style={s.recordTop}><Text style={s.recordTitle} numberOfLines={2}>{title}</Text><Badge value={level(row)} /></View>
      {sub ? <Text style={s.recordSub} numberOfLines={2}>{sub.replace(UUID, '')}</Text> : null}
      <Text style={s.meta}>{meta}</Text></View></Pressable>;
}

const time = (v: any) => (v ? new Date(v).toLocaleString() : '');
const list = (v: any) => (Array.isArray(v) ? v.map(String).join(', ') : '');
function facts(tab: Tab, d: any): [string, string][] {
  const all: [string, any][] = tab === 'Alerts'
    ? [['Status', words(d.status || '')], ['Created', time(d.created_at)], ['Assigned to', d.assigned_to], ['Source addresses', list(d.source_ips)], ['Affected users', list(d.affected_users)], ['MITRE tactic', d.mitre_tactic], ['MITRE technique', d.mitre_technique], ['Risk score', d.risk_score], ['Hits', d.hit_count], ['Events', d.event_ids?.length], ['Respond by', time(d.sla_breach_at)], ['Resolved', time(d.resolved_at)], ['Notes', d.notes]]
    : tab === 'Cases'
      ? [['Status', words(d.status || '')], ['Assigned to', d.assigned_to], ['Opened by', d.created_by], ['Opened', time(d.created_at)], ['Updated', time(d.updated_at)], ['Closed', time(d.closed_at)], ['Closing reason', d.resolution_reason], ['Linked alerts', d.linked_alerts?.length], ['Linked events', d.linked_events?.length], ['Tags', list(d.tags)]]
      : [['Type', words(d.connector_type || '')], ['State', words(d.health_status || '')], ['Enabled', d.enabled ? 'Yes' : 'No'], ['Last polled', time(d.last_polled_at)], ['Polls every', d.poll_interval_seconds ? d.poll_interval_seconds + ' seconds' : ''], ['Events collected', d.events_ingested_total != null ? Number(d.events_ingested_total).toLocaleString() : ''], ['Last error', d.last_error]];
  return all.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => [k, String(v)]);
}

function Detail({ visible, tab, d, onClose }: { visible: boolean; tab: Tab; d: any; onClose: () => void }) {
  return <Modal visible={visible} animationType="slide" presentationStyle="pageSheet" onRequestClose={onClose}><SafeAreaView style={s.safe} edges={['bottom']}>
    <View style={s.sheetHead}><Text style={s.sheetTitle}>{tab === 'Sources' ? 'Data source' : tab === 'Cases' ? 'Case' : 'Alert'}</Text><Pressable onPress={onClose} style={s.icon} accessibilityRole="button" accessibilityLabel="Close details"><Ionicons name="close" size={23} color={C.muted} /></Pressable></View>
    {d ? <ScrollView contentContainerStyle={s.sheet}><View style={{ alignSelf: 'flex-start' }}><Badge value={level(d)} /></View>
      <Text style={s.detailTitle} selectable>{d.title || d.name}</Text>{d.description ? <Text style={s.detailText} selectable>{d.description}</Text> : null}
      <Panel style={[s.card, { marginTop: 20 }]}>{facts(tab, d).map(([k, v], i) => <View key={k} style={[s.fact, i === 0 && { borderTopWidth: 0 }]}><Text style={s.factKey}>{k}</Text><Text style={s.factValue} selectable>{v}</Text></View>)}</Panel></ScrollView> : null}
  </SafeAreaView></Modal>;
}

const s = StyleSheet.create({
  safe: { flex: 1, backgroundColor: C.bg }, fill: { flex: 1, width: '100%', maxWidth: 900, alignSelf: 'center' }, center: { alignItems: 'center', justifyContent: 'center' }, pad: { paddingHorizontal: 18 },
  top: { height: 58, paddingLeft: 20, paddingRight: 12, flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', borderBottomWidth: 1, borderBottomColor: '#192234' },
  icon: { width: 44, height: 44, alignItems: 'center', justifyContent: 'center' },
  head: { paddingHorizontal: 20, paddingTop: 18, paddingBottom: 14, flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between' },
  page: { fontSize: 30, fontWeight: '800', color: C.white, letterSpacing: -0.3, ...glow(C.pink, 14) },
  status: { minHeight: 28, paddingHorizontal: 11, borderWidth: 1, backgroundColor: C.panel, flexDirection: 'row', alignItems: 'center', gap: 7 }, dot: { width: 7, height: 7 }, statusText: { fontFamily: MONO, fontSize: 12 },
  chips: { paddingHorizontal: 18, paddingBottom: 12, gap: 8 }, chip: { minHeight: 44, paddingHorizontal: 15, borderWidth: 1, borderColor: C.line, backgroundColor: C.panel, justifyContent: 'center' }, chipOn: { backgroundColor: C.yellow, borderColor: C.yellow }, chipText: { fontFamily: MONO, color: C.white, fontSize: 13 },
  content: { paddingHorizontal: 18, paddingBottom: 28, gap: 12, flexGrow: 1 },
  metrics: { flexDirection: 'row', flexWrap: 'wrap', gap: 12 }, metric: { flexGrow: 1, flexBasis: '44%' }, metricBox: { minHeight: 116, padding: 16 }, metricValue: { fontFamily: MONO, fontSize: 27, fontWeight: '700', color: C.white, marginTop: 10 }, metricLabel: { fontSize: 13, color: C.muted, marginTop: 2 },
  card: { paddingHorizontal: 16, paddingVertical: 6 }, cardTitle: { fontFamily: MONO, color: C.cyan, fontSize: 14, paddingVertical: 10 },
  barRow: { flexDirection: 'row', alignItems: 'center', minHeight: 34, gap: 10 }, barLabel: { width: 64, color: C.muted, fontSize: 13, textTransform: 'capitalize' }, track: { flex: 1, height: 8, backgroundColor: '#1A2438', overflow: 'hidden' }, barFill: { height: 8 }, barValue: { minWidth: 52, textAlign: 'right', color: C.white, fontSize: 13, fontVariant: ['tabular-nums'] },
  ipRow: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', minHeight: 40 }, ip: { fontFamily: MONO, color: C.white, fontSize: 14, fontVariant: ['tabular-nums'] }, foot: { color: C.muted, fontSize: 12, textAlign: 'center', marginTop: 6 },
  record: { borderWidth: 1, borderColor: C.line, backgroundColor: C.panel, overflow: 'hidden', flexDirection: 'row' }, stripe: { width: 4 }, recordBody: { flex: 1, padding: 14 }, recordTop: { flexDirection: 'row', alignItems: 'flex-start', justifyContent: 'space-between', gap: 10 }, recordTitle: { flex: 1, fontSize: 15, lineHeight: 20, fontWeight: '700', color: C.white }, recordSub: { fontSize: 13, lineHeight: 18, color: C.muted, marginTop: 5 }, meta: { fontFamily: MONO, fontSize: 11, color: C.muted, marginTop: 9 },
  badge: { borderWidth: 1, paddingHorizontal: 8, paddingVertical: 3 }, badgeText: { fontFamily: MONO, fontSize: 12 },
  empty: { flex: 1, minHeight: 260, alignItems: 'center', justifyContent: 'center', gap: 10 }, emptyTitle: { color: C.white, fontSize: 17, fontWeight: '700' }, emptyText: { color: C.muted, fontSize: 14 },
  bar: { borderTopWidth: 1, borderTopColor: C.pink + '88', backgroundColor: '#070914', flexDirection: 'row', justifyContent: 'space-around', paddingTop: 6 }, tab: { flex: 1, minHeight: 52, alignItems: 'center', justifyContent: 'center', gap: 3 }, tabText: { fontFamily: MONO, fontSize: 11, color: C.muted },
  sheetHead: { height: 60, paddingLeft: 22, paddingRight: 10, flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', borderBottomWidth: 1, borderBottomColor: C.line }, sheetTitle: { color: C.white, fontSize: 18, fontWeight: '800' }, sheet: { padding: 22, paddingBottom: 40, width: '100%', maxWidth: 700, alignSelf: 'center' },
  detailTitle: { fontSize: 24, lineHeight: 30, fontWeight: '800', color: C.white, marginTop: 14 }, detailText: { fontSize: 15, lineHeight: 22, color: C.muted, marginTop: 12 }, fact: { paddingVertical: 12, borderTopWidth: 1, borderTopColor: '#1D2A3E' }, factKey: { fontFamily: MONO, fontSize: 12, color: C.cyan }, factValue: { fontSize: 15, lineHeight: 21, color: C.white, marginTop: 4 },
});
