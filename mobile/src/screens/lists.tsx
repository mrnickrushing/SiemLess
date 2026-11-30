import React, { useEffect, useState } from 'react';
import { ActivityIndicator, FlatList, Pressable, RefreshControl, StyleSheet, Text, TextInput, View } from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { usePaged, useLoad, useMe } from '../data';
import { ScreenProps, useNav } from '../nav';
import { ago, C, MONO, words } from '../theme';
import { Backdrop, Chips, Empty, Loading, Notice, Row } from '../ui';

const IDS = / [0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/g; // noise in a two-line summary
const SEVERITIES = [['all', 'Any severity'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']] as const;
const meta = (...parts: any[]) => parts.filter(Boolean).join('  ·  ');

/** An endless list with pull to refresh and the usual states. */
export function Feed({ path, render, empty, header, top, size }: { path: string; render: (row: any) => React.ReactElement; empty: React.ReactElement; header?: React.ReactElement; top?: React.ReactElement; size?: number }) {
  const { rows, total, busy, error, reload, more } = usePaged(path, size);
  return <View style={l.fill}>{header}
    {error ? <Pressable onPress={() => void reload()} style={l.pad} accessibilityRole="button" accessibilityLabel={error + ' Try again'}><Notice text={error + ' Tap to try again.'} /></Pressable> : null}
    <FlatList data={rows || []} keyExtractor={(r, i) => String(r.id || i)} renderItem={({ item }) => render(item)} contentContainerStyle={l.content} keyboardShouldPersistTaps="handled" keyboardDismissMode="on-drag"
      refreshControl={<RefreshControl refreshing={busy && !!rows && rows.length === 0} tintColor={C.cyan} onRefresh={() => void reload()} />}
      onEndReachedThreshold={0.6} onEndReached={() => { if (rows?.length && !error) more(); }}
      ListHeaderComponent={top}
      ListEmptyComponent={rows ? empty : error ? undefined : <Loading />}
      ListFooterComponent={!rows?.length ? undefined : busy ? <ActivityIndicator color={C.cyan} style={l.foot} /> : <Text style={l.count}>{rows.length.toLocaleString()} of {Math.max(total, rows.length).toLocaleString()}</Text>} />
  </View>;
}

export const AlertRow = ({ row }: { row: any }) => {
  const nav = useNav();
  return <Row title={row.title} sub={(row.description || '').replace(IDS, '')} badge={row.severity} onPress={() => nav.push('Alert', { id: String(row.id) })}
    meta={meta(words(row.status), ago(row.created_at), row.hit_count > 1 && row.hit_count + ' hits', row.assigned_to)} />;
};

export const EventRow = ({ row }: { row: any }) => {
  const nav = useNav(), { canWrite } = useMe(), title = row.message || words(row.category), id = String(row.id);
  // The quick button is beside the row, not in it, so that VoiceOver can reach it.
  return <View style={l.event}><View style={l.grow}><Row title={title} badge={row.severity} onPress={() => nav.push('Event', { id })} meta={meta(ago(row.timestamp), row.hostname, row.user, row.source_ip)} /></View>
    {canWrite ? <Pressable onPress={() => nav.push('Event', { id, triage: true })} style={({ pressed }) => [l.ask, pressed && { opacity: 0.6 }]} accessibilityRole="button" accessibilityLabel={'AI triage: ' + title} accessibilityHint="Says what this event is and how to fix it"><Ionicons name="sparkles-outline" size={20} color={C.pink} /></Pressable> : null}</View>;
};

export function Alerts() {
  const { session } = useMe();
  const [status, setStatus] = useState<'open' | 'investigating' | 'mine' | 'resolved' | 'false_positive' | 'all'>('open'), [severity, setSeverity] = useState<(typeof SEVERITIES)[number][0]>('all');
  const q = [status === 'mine' ? 'assigned_to=' + encodeURIComponent(session.username) : status === 'all' ? '' : 'status=' + status, severity === 'all' ? '' : 'severity=' + severity].filter(Boolean).join('&');
  return <Feed path={'/alerts' + (q ? '?' + q : '')} render={(row) => <AlertRow row={row} />}
    header={<View><Chips label="Status" value={status} onChange={setStatus} options={[['open', 'Open'], ['investigating', 'Investigating'], ...(session.demo ? [] : [['mine', 'Mine'] as const]), ['resolved', 'Resolved'], ['false_positive', 'False positive'], ['all', 'All']]} />
      <Chips label="Severity" value={severity} onChange={setSeverity} options={SEVERITIES} /></View>}
    empty={<Empty icon="shield-checkmark-outline" title="No alerts here" text="Nothing matches these filters. Pull down to check again." />} />;
}

export function Cases() {
  const nav = useNav();
  const [status, setStatus] = useState<'all' | 'open' | 'investigating' | 'contained' | 'resolved' | 'closed'>('all'), [search, setSearch] = useState('');
  const q = [status === 'all' ? '' : 'status=' + status, search ? 'search=' + encodeURIComponent(search) : ''].filter(Boolean).join('&');
  return <Feed path={'/cases' + (q ? '?' + q : '')}
    header={<View><SearchBox placeholder="Search case titles" onSearch={setSearch} /><Chips label="Status" value={status} onChange={setStatus} options={[['all', 'All'], ['open', 'Open'], ['investigating', 'Investigating'], ['contained', 'Contained'], ['resolved', 'Resolved'], ['closed', 'Closed']]} /></View>}
    render={(row) => <Row title={row.title} sub={(row.description || '').replace(IDS, '')} badge={row.severity} meta={meta(words(row.status), ago(row.created_at), row.assigned_to)} onPress={() => nav.push('Case', { id: String(row.id) })} />}
    empty={<Empty title="No cases here" text={search || status !== 'all' ? 'Nothing matches. Try another filter.' : 'Open an alert and choose Open a case to start one.'} />} />;
}

/** Searches as you pause typing, or at once from the keyboard. */
export function SearchBox({ placeholder, onSearch, initial = '', live = true }: { placeholder: string; onSearch: (v: string) => void; initial?: string; live?: boolean }) {
  const [text, setText] = useState(initial);
  useEffect(() => { setText(initial); }, [initial]);
  useEffect(() => { if (!live) return; const t = setTimeout(() => onSearch(text.trim()), 450); return () => clearTimeout(t); }, [text, live]);
  return <View style={l.search}><Ionicons name="search" size={18} color={C.cyan} />
    <TextInput style={l.searchInput} value={text} onChangeText={setText} placeholder={placeholder} accessibilityLabel={placeholder} placeholderTextColor="#6F86A8" autoCapitalize="none" autoCorrect={false} returnKeyType="search" maxLength={500} onSubmitEditing={() => onSearch(text.trim())} />
    {text ? <Pressable onPress={() => { setText(''); onSearch(''); }} style={l.clear} accessibilityRole="button" accessibilityLabel="Clear search"><Ionicons name="close-circle" size={18} color={C.muted} /></Pressable> : null}</View>;
}

const RANGES = [['1', 'Last hour'], ['24', '24 hours'], ['168', '7 days'], ['all', 'All time']] as const;
export function Search() {
  const [query, setQuery] = useState(''), [range, setRange] = useState<(typeof RANGES)[number][0]>('24');
  // Fixed while the filters stay the same, so paging does not shift.
  const start = React.useMemo(() => (range === 'all' ? '' : new Date(Date.now() - Number(range) * 3600e3).toISOString()), [range, query]);
  const q = [query ? 'q=' + encodeURIComponent(query) : '', start ? 'start_time=' + encodeURIComponent(start) : ''].filter(Boolean).join('&');
  return <Feed path={(query ? '/search' : '/events') + (q ? '?' + q : '')} render={(row) => <EventRow row={row} />}
    header={<View><SearchBox placeholder="Search events" live={false} initial={query} onSearch={setQuery} /><Chips label="Time range" value={range} onChange={setRange} options={RANGES} />
      {query ? null : <Chips label="Example searches" value={'' as string} onChange={setQuery} options={[['failed', 'failed'], ['severity:critical', 'severity:critical'], ['category:authentication AND action:failed', 'failed sign-ins'], ['severity:high AND NOT user:root', 'high, not root']]} />}</View>}
    empty={<Empty icon="search-outline" title="No events found" text="Try a longer time range, or a search such as user:alice or source_ip:10.0.0.1." />} />;
}

export const Plain = ({ children }: { children: React.ReactNode }) => <View style={l.screen}><Backdrop /><View style={l.inner}>{children}</View></View>;

export function ApprovalsScreen({ navigation }: ScreenProps<'Approvals'>) {
  const [status, setStatus] = useState<'pending_approval' | 'all'>('pending_approval');
  return <Plain><Feed path={'/agent/actions?limit=200' + (status === 'all' ? '' : '&status=' + status)}
    header={<Chips label="Status" value={status} onChange={setStatus} options={[['pending_approval', 'Waiting for you'], ['all', 'All']]} />}
    render={(r) => <Row title={words(r.action) + ': ' + r.target} sub={r.justification} badge={r.status} meta={meta(ago(r.created_at), r.requested_by)} onPress={() => navigation.push('Approval', { id: r.id })} />}
    empty={<Empty icon="checkmark-done-outline" title="Nothing is waiting" text="Response actions proposed by the AI agent appear here for a person to approve or reject." />} /></Plain>;
}

export function TriageListScreen({ navigation }: ScreenProps<'TriageList'>) {
  const [kind, setKind] = useState<'draft' | 'all' | 'events'>('draft');
  const header = <Chips label="Show" value={kind} onChange={setKind} options={[['draft', 'To review'], ['all', 'All alerts'], ['events', 'Events']]} />;
  if (kind === 'events') return <Plain><Feed key="events" path="/ai/events/triage?limit=200" header={header}
    render={(r) => <Row title={r.headline} sub={r.message} badge={r.verdict} meta={meta(ago(r.finished_at), r.hostname, r.requested_by)} onPress={() => navigation.push('Event', { id: r.event_id })} />}
    empty={<Empty icon="sparkles-outline" title="No events yet" text="Open an event and ask the AI what it is. The answers are kept here." />} /></Plain>;
  return <Plain><Feed key="alerts" path={'/agent/triage?limit=200' + (kind === 'all' ? '' : '&status=draft')} header={header}
    render={(r) => <Row title={words(r.verdict) + ', ' + Math.round(r.confidence * 100) + '% confident'} sub={r.summary} badge={r.status} stripe={r.verdict} meta={meta(ago(r.created_at), r.agent)} onPress={() => navigation.push('Triage', { id: r.id })} />}
    empty={<Empty icon="sparkles-outline" title="No reports here" text="Draft reports by the AI triage agent appear here for review." />} /></Plain>;
}

export function AssetsScreen({ navigation }: ScreenProps<'Assets'>) {
  const [search, setSearch] = useState('');
  return <Plain><Feed path={'/assets' + (search ? '?search=' + encodeURIComponent(search) : '')} header={<SearchBox placeholder="Search host names" onSearch={setSearch} />}
    render={(r) => <Row title={r.hostname} badge={r.criticality} sub={[r.os_type, r.os_version, (r.ip_addresses || []).join(', ')].filter(Boolean).join('  ')} meta={meta(r.last_seen && 'seen ' + ago(r.last_seen), r.cve_count > 0 && r.cve_count + ' vulnerabilities')} onPress={() => navigation.push('Asset', { id: r.id })} />}
    empty={<Empty icon="desktop-outline" title="No assets found" text="Hosts appear here once they show up in your events." />} /></Plain>;
}

export function SourcesScreen({ navigation }: ScreenProps<'Sources'>) {
  return <Plain><Feed path="/connectors" render={(r) => <Row title={r.name || words(r.connector_type)} badge={r.health_status} sub={r.last_error || words(r.connector_type)}
    meta={meta(r.events_ingested_total != null && Number(r.events_ingested_total).toLocaleString() + ' events', r.last_polled_at && 'polled ' + ago(r.last_polled_at))} onPress={() => navigation.push('Source', { id: String(r.id) })} />}
    empty={<Empty icon="server-outline" title="No sources yet" text="Add cloud sources in the web console." />} /></Plain>;
}

/** How many proposals wait for a decision; null until known. */
export const usePending = () => { const { data, reload } = useLoad<any[]>('/agent/actions?status=pending_approval&limit=200'); return { count: Array.isArray(data) ? data.filter((a) => a.status === 'pending_approval').length : null, reload }; };

const l = StyleSheet.create({
  event: { flexDirection: 'row', gap: 8 }, grow: { flex: 1 }, ask: { width: 48, minHeight: 48, alignItems: 'center', justifyContent: 'center', borderWidth: 1, borderColor: C.pink + '66', backgroundColor: C.panel },
  fill: { flex: 1 }, pad: { paddingHorizontal: 18 }, content: { paddingHorizontal: 18, paddingBottom: 28, gap: 12, flexGrow: 1 }, foot: { paddingVertical: 16 }, count: { fontFamily: MONO, fontSize: 12, color: C.muted, textAlign: 'center', paddingVertical: 12 },
  screen: { flex: 1, backgroundColor: C.bg }, inner: { flex: 1, width: '100%', maxWidth: 900, alignSelf: 'center', paddingTop: 14 },
  search: { marginHorizontal: 18, marginBottom: 12, minHeight: 48, borderWidth: 1, borderColor: C.line, backgroundColor: '#080D1BEE', flexDirection: 'row', alignItems: 'center', paddingLeft: 14, gap: 10 }, searchInput: { flex: 1, minHeight: 46, color: C.white, fontSize: 16 }, clear: { width: 46, height: 46, alignItems: 'center', justifyContent: 'center' },
});
