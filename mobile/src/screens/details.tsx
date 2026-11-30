import React, { useState } from 'react';
import { Text, View } from 'react-native';
import { call, changed, useAction, useLoad, useMe } from '../data';
import { ScreenProps, useNav } from '../nav';
import { ago, C, list, MONO, when, words } from '../theme';
import { Ask, Badge, Button, Confirm, Facts, Link, Notice, Page, Row, Section } from '../ui';
import { EventAI } from './eventai';
import { EventRow } from './lists';
import { s } from './alert';

export function EventScreen({ route }: ScreenProps<'Event'>) {
  const { data: e, error, busy, reload } = useLoad('/events/' + encodeURIComponent(route.params.id));
  const fields = Object.entries((e?.parsed_fields || {}) as Record<string, any>).filter(([, v]) => v !== null && v !== '').slice(0, 40).map(([k, v]): [string, any] => [k, typeof v === 'object' ? JSON.stringify(v) : String(v)]);
  const port = (ip: any, p: any) => (ip ? ip + (p ? ':' + p : '') : '');
  return <Page loading={!e} error={error} busy={busy} onRefresh={() => void reload()}>{e ? <>
    <View style={s.badges}><Badge value={e.severity} /><Text style={s.risk}>{words(e.category)}</Text></View>
    <Text style={s.title} selectable accessibilityRole="header">{e.message || words(e.category)}</Text>
    <EventAI id={route.params.id} start={route.params.triage} />
    <Section title="Details"><Facts items={[['Time', when(e.timestamp)], ['Host', e.hostname], ['User', e.user], ['Action', e.action], ['Process', e.process], ['From', port(e.source_ip, e.source_port)], ['To', port(e.destination_ip, e.destination_port)], ['Country', e.country], ['Log type', e.log_type], ['Source', e.log_source], ['Risk', e.risk_score], ['Tags', list(e.tags)]]} /></Section>
    {fields.length ? <Section title="Fields"><Facts items={fields} /></Section> : null}
    {e.raw_log ? <Section title="Raw log"><Text selectable style={{ fontFamily: MONO, fontSize: 12, lineHeight: 18, color: C.muted }}>{String(e.raw_log).slice(0, 6000)}</Text></Section> : null}
  </> : null}</Page>;
}

export function AssetScreen({ route }: ScreenProps<'Asset'>) {
  const path = '/assets/' + encodeURIComponent(route.params.id);
  const { data: a, error, busy, reload } = useLoad(path), events = useLoad(path + '/events?page_size=20');
  const vulns: any[] = [...(a?.vulnerabilities || [])].sort((x, y) => (y.cvss_score ?? 0) - (x.cvss_score ?? 0)), software: any[] = a?.software || [];
  const [all, setAll] = useState(false);
  return <Page loading={!a} error={error} busy={busy} onRefresh={() => { void reload(); void events.reload(); }}>{a ? <>
    <View style={s.badges}><Badge value={a.criticality} /><Text style={s.risk}>criticality</Text></View>
    <Text style={s.title} selectable accessibilityRole="header">{a.hostname}</Text>
    <Section title="Details"><Facts items={[['Addresses', list(a.ip_addresses)], ['System', [a.os_type, a.os_version].filter(Boolean).join(' ')], ['Type', words(a.asset_type)], ['First seen', when(a.first_seen)], ['Last seen', when(a.last_seen)], ['Tags', list(a.tags)]]} /></Section>
    <Section title={'Vulnerabilities (' + vulns.length + ')'}>{vulns.length ? (all ? vulns : vulns.slice(0, 10)).map((v) => <Row key={v.id} title={v.cve_id} badge={v.severity || 'unknown'} sub={v.description} meta={v.cvss_score != null ? 'CVSS ' + v.cvss_score : ''} />) : <Text style={s.muted}>None recorded. Scans run in the web console.</Text>}
      {vulns.length > 10 && !all ? <Link title={'Show all ' + vulns.length} onPress={() => setAll(true)} /> : null}</Section>
    {software.length ? <Section title={'Software (' + software.length + ')'}><Facts items={software.slice(0, 40).map((x): [string, any] => [x.name, x.version || 'unknown version'])} /></Section> : null}
    {events.data?.items?.length ? <Section title={'Recent events (' + Number(events.data.total).toLocaleString() + ')'}>{events.data.items.map((e: any) => <EventRow key={e.id} row={e} />)}</Section> : null}
  </> : null}</Page>;
}

export function SourceScreen({ route }: ScreenProps<'Source'>) {
  const { data: d, error, busy, reload } = useLoad('/connectors/' + encodeURIComponent(route.params.id));
  return <Page loading={!d} error={error} busy={busy} onRefresh={() => void reload()}>{d ? <>
    <View style={s.badges}><Badge value={d.health_status || (d.enabled ? 'enabled' : 'disabled')} /></View><Text style={s.title} accessibilityRole="header">{d.name || words(d.connector_type)}</Text>
    {d.last_error ? <View style={{ marginTop: 16 }}><Notice text={d.last_error} /></View> : null}
    <Section title="Details"><Facts items={[['Type', words(d.connector_type)], ['Enabled', d.enabled ? 'Yes' : 'No'], ['Last polled', when(d.last_polled_at)], ['Polls every', d.poll_interval_seconds ? d.poll_interval_seconds + ' seconds' : ''], ['Events ingested', d.events_ingested_total != null ? Number(d.events_ingested_total).toLocaleString() : '']]} /></Section>
  </> : null}</Page>;
}

/** What the agent based its conclusion on. Alerts and events open. */
function Evidence({ items }: { items: any[] }) {
  const nav = useNav(), id = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
  return items?.length ? <Section title={'Evidence (' + items.length + ')'}>{items.map((e, i) => {
    const to = id.test(e.ref) && (e.type === 'alert' || e.type === 'event') ? () => nav.push(e.type === 'alert' ? 'Alert' : 'Event', { id: e.ref }) : undefined;
    return <Row key={i} title={e.note || e.ref} meta={to ? e.type : e.type + '  ·  ' + e.ref} onPress={to} />;
  })}</Section> : null;
}

const EFFECT: Record<string, string> = { block_ip: 'block this address', disable_user: 'disable this user', isolate_host: 'isolate this host', revoke_sessions: "end this user's sessions" };

export function ApprovalScreen({ route, navigation }: ScreenProps<'Approval'>) {
  const id = route.params.id, { session, canWrite } = useMe();
  const { data: a, setData, error, busy, reload } = useLoad('/agent/actions/' + encodeURIComponent(id));
  const act = useAction(), [ask, setAsk] = useState<Ask | null>(null);
  const decide = (d: 'approve' | 'reject', note: string) => act.run(d, async () => { const r = await call('POST', '/agent/actions/' + encodeURIComponent(id) + '/' + d, note ? { note } : {}); setData(r); changed({ id, patch: r }); });
  const open = (x: Ask) => { act.setError(''); setAsk(x); };
  const failed = a?.status === 'failed' ? a.result?.error : '';
  return <Page loading={!a} error={error} busy={busy} onRefresh={() => void reload()}>{a ? <>
    <View style={s.badges}><Badge value={a.status} /></View><Text style={s.title} selectable accessibilityRole="header">{words(a.action)}</Text><Text style={[s.title, { color: C.cyan, marginTop: 4 }]} selectable>{a.target}</Text>
    <Text style={s.text} selectable>{a.justification}</Text>
    {failed ? <View style={{ marginTop: 16 }}><Notice text={'Approved, but it failed: ' + failed} /></View> : null}
    {a.status === 'pending_approval' ? canWrite ? <View style={s.actions}>
      <Button title="Approve" disabled={!!act.busy} onPress={() => open({ title: words(a.action) + '?', text: a.target + '\n\nApproving adds it to the watchlist and tells your response automation, if one is connected, to ' + (EFFECT[a.action] || 'do this') + '. This cannot be undone from the app.', confirm: 'Approve', danger: true, input: 'Note (optional)', run: (note) => decide('approve', note) })} />
      <Button title="Reject" kind="secondary" disabled={!!act.busy} onPress={() => open({ title: 'Reject this action?', text: 'Nothing is done. The agent can propose it again.', confirm: 'Reject', input: 'Note (optional)', run: (note) => decide('reject', note) })} />
    </View> : <Text style={s.readonly}>{session.demo ? 'The demo is read-only.' : 'Your account cannot decide this.'}</Text> : null}
    <Section title="Details"><Facts items={[['Proposed by', a.requested_by], ['Proposed', when(a.created_at)], ['Expires', a.status === 'pending_approval' ? when(a.expires_at) : ''], ['Decided by', a.decided_by], ['Decided', when(a.decided_at)], ['Note', a.decision_note], ['Automation', a.result?.webhook ? (a.result.webhook.status_code ? 'answered ' + a.result.webhook.status_code : 'error') : a.status === 'executed' ? 'none connected' : '']]} /></Section>
    {a.alert_id ? <Link title="View the alert" onPress={() => navigation.push('Alert', { id: a.alert_id })} /> : null}
    <Evidence items={a.evidence} />
    <Confirm ask={ask} busy={!!act.busy} error={act.error} onClose={() => { setAsk(null); if (act.error) void reload(); }} />
  </> : null}</Page>;
}

export function TriageScreen({ route, navigation }: ScreenProps<'Triage'>) {
  const id = route.params.id, { session, canWrite } = useMe();
  // There is no endpoint for one report.
  const { data: t, setData, error, busy, reload } = useLoad<any>('/agent/triage?limit=200', async (p) => { const r = (await call('GET', p)).find((x: any) => x.id === id); if (!r) throw new Error('This report is no longer among the latest 200.'); return r; });
  const act = useAction(), [ask, setAsk] = useState<Ask | null>(null);
  const decide = (d: 'accept' | 'discard', note: string) => act.run(d, async () => { const r = await call('POST', '/agent/triage/' + encodeURIComponent(id) + '/' + d, note ? { note } : {}); setData(r); changed({ id, patch: r }); });
  const open = (x: Ask) => { act.setError(''); setAsk(x); };
  return <Page loading={!t} error={error} busy={busy} onRefresh={() => void reload()}>{t ? <>
    <View style={s.badges}><Badge value={t.verdict} /><Badge value={t.status} /><Text style={s.risk}>{Math.round(t.confidence * 100)}% confident</Text></View>
    <Text style={s.text} selectable>{t.summary}</Text>
    {t.status === 'draft' ? canWrite ? <View style={s.actions}>
      <Button title="Accept" disabled={!!act.busy} onPress={() => open({ title: 'Accept this report?', text: "It is added to the alert's notes under your name. The alert's status does not change.", confirm: 'Accept', input: 'Note (optional)', run: (n) => decide('accept', n) })} />
      <Button title="Discard" kind="secondary" disabled={!!act.busy} onPress={() => open({ title: 'Discard this report?', text: 'The alert is not changed.', confirm: 'Discard', input: 'Note (optional)', run: (n) => decide('discard', n) })} />
    </View> : <Text style={s.readonly}>{session.demo ? 'The demo is read-only.' : 'Your account cannot decide this.'}</Text> : null}
    {t.recommended_actions?.length ? <Section title="Recommended">{t.recommended_actions.map((r: string, i: number) => <Text key={i} style={s.notes}>{i + 1}. {r}</Text>)}</Section> : null}
    <Section title="Details"><Facts items={[['Written by', t.agent], ['Written', ago(t.created_at)], ['Reviewed by', t.reviewed_by], ['Reviewed', when(t.reviewed_at)]]} /></Section>
    <Link title="View the alert" onPress={() => navigation.push('Alert', { id: t.alert_id })} />
    <Evidence items={t.evidence} />
    <Confirm ask={ask} busy={!!act.busy} error={act.error} onClose={() => { setAsk(null); if (act.error) void reload(); }} />
  </> : null}</Page>;
}
