import React, { useState } from 'react';
import { StyleSheet, Text, View } from 'react-native';
import { call, changed, get, useAction, useLoad, useMe } from '../data';
import { ScreenProps } from '../nav';
import { ago, C, list, when, words } from '../theme';
import { Ask, Badge, Button, Confirm, Facts, Link, Notice, Page, Row, Section } from '../ui';
import { AlertRow, EventRow } from './lists';

export function AlertScreen({ route, navigation }: ScreenProps<'Alert'>) {
  const id = route.params.id, { session, canWrite } = useMe();
  const { data: alert, setData, error, busy, reload } = useLoad('/alerts/' + id);
  // Events, related alerts and triage come together; an older server or an error just leaves them out.
  const context = useLoad('/agent/alerts/' + id + '/context?event_limit=25');
  const act = useAction();
  const [ask, setAsk] = useState<Ask | null>(null), [all, setAll] = useState(false);
  const patch = (name: string, body: any) => act.run(name, async () => { const a = await call('PATCH', '/alerts/' + id, body); setData(a); changed({ id, patch: a }); });
  const open = (a: Ask) => { act.setError(''); setAsk(a); };
  const mine = alert?.assigned_to === session.username, done = alert && ['resolved', 'false_positive'].includes(alert.status);
  const addNote = async (text: string) => act.run('note', async () => {
    const now = await get('/alerts/' + id); // notes are one text, so add to the latest
    const line = '[' + session.username + ' ' + new Date().toISOString().slice(0, 16).replace('T', ' ') + ' UTC] ' + text;
    const a = await call('PATCH', '/alerts/' + id, { notes: now.notes ? now.notes + '\n\n' + line : line });
    setData(a);
  });
  const ctx = context.data, related: any[] = ctx?.related_alerts || [], events: any[] = ctx?.events || [], triage: any[] = ctx?.prior_triage || [];
  return <Page loading={!alert} error={error} busy={busy} onRefresh={() => { void reload(); void context.reload(); }}>{alert ? <>
    <View style={s.badges}><Badge value={alert.severity} /><Badge value={alert.status} />{alert.risk_score != null ? <Text style={s.risk}>risk {Math.round(alert.risk_score)}</Text> : null}</View>
    <Text style={s.title} selectable accessibilityRole="header">{alert.title}</Text>
    <Text style={s.text} selectable>{alert.description}</Text>
    {act.error && !ask ? <View style={{ marginTop: 14 }}><Notice text={act.error} /></View> : null}
    {canWrite ? <View style={s.actions}>
      {alert.status === 'open' ? <Button title="Acknowledge" busy={act.busy === 'ack'} disabled={!!act.busy} onPress={() => void patch('ack', { status: 'investigating', ...(alert.assigned_to ? {} : { assigned_to: session.username }) })} /> : null}
      {done ? <Button title="Reopen" kind="secondary" busy={act.busy === 'reopen'} disabled={!!act.busy} onPress={() => void patch('reopen', { status: 'open' })} />
        : <View style={s.pair}><View style={s.half}><Button title="Resolve" kind="secondary" disabled={!!act.busy} onPress={() => open({ title: 'Resolve this alert?', text: 'It leaves the open list. You can reopen it later.', confirm: 'Resolve', run: () => patch('resolve', { status: 'resolved' }) })} /></View>
          <View style={s.half}><Button title="False alarm" kind="secondary" disabled={!!act.busy} onPress={() => open({ title: 'Mark as a false positive?', text: 'This counts against the rule that raised it. You can reopen it later.', confirm: 'Mark false positive', run: () => patch('fp', { status: 'false_positive' }) })} /></View></View>}
      <View style={s.links}>
        <Link title={mine ? 'Unassign me' : 'Assign to me'} disabled={!!act.busy} onPress={() => void patch('assign', { assigned_to: mine ? null : session.username })} />
        <Link title="Open a case" disabled={!!act.busy} onPress={() => open({ title: 'Open a case from this alert?', text: 'Unresolved alerts from the last 24 hours that share an address or user are added to it, with their events.', confirm: 'Open the case', run: async () => {
          let caseId = '';
          const ok = await act.run('case', async () => { caseId = (await call('POST', '/cases/from-alert/' + id, { hours: 24 })).case_id; changed('reload'); });
          if (ok) navigation.push('Case', { id: caseId });
          return ok;
        } })} />
      </View></View> : <Text style={s.readonly}>{session.demo ? 'The demo is read-only.' : 'Your account is read-only.'}</Text>}
    <Section title="Details"><Facts items={[['Assigned to', alert.assigned_to || 'Nobody'], ['Created', when(alert.created_at)], ['Hits', alert.hit_count > 1 ? alert.hit_count : ''], ['Source addresses', list(alert.source_ips)], ['Affected users', list(alert.affected_users)],
      ['MITRE tactic', alert.mitre_tactic], ['MITRE technique', alert.mitre_technique], ['Triaged', when(alert.triaged_at)], ['Resolved', when(alert.resolved_at)], ['Due by', when(alert.sla_breach_at)]]} /></Section>
    {triage.length ? <Section title="AI triage">{triage.map((t) => <Row key={t.id} title={words(t.verdict) + ', ' + Math.round(t.confidence * 100) + '% confident'} sub={t.summary} badge={t.status} stripe={t.verdict} meta={ago(t.created_at)} onPress={() => navigation.push('Triage', { id: t.id })} />)}</Section> : null}
    {events.length ? <Section title={'Events (' + (ctx.events_total || events.length) + ')'}>{(all ? events : events.slice(0, 5)).map((e) => <EventRow key={e.id} row={e} />)}{events.length > 5 && !all ? <Link title={'Show ' + events.length} onPress={() => setAll(true)} /> : null}</Section> : null}
    {related.length ? <Section title="Related, last 7 days">{related.slice(0, 5).map((r) => <AlertRow key={r.id} row={r} />)}</Section> : null}
    {alert.notes || canWrite ? <Section title="Notes" right={canWrite ? <Link title="Add note" disabled={!!act.busy} onPress={() => open({ title: 'Add a note', text: 'Everyone who can see this alert can read it.', confirm: 'Add note', input: 'Note', required: true, run: addNote })} /> : null}>
      {alert.notes ? <Text style={s.notes} selectable>{alert.notes}</Text> : <Text style={s.muted}>No notes yet.</Text>}</Section> : null}
    <Confirm ask={ask} busy={!!act.busy} error={act.error} onClose={() => setAsk(null)} />
  </> : null}</Page>;
}

export const s = StyleSheet.create({
  badges: { flexDirection: 'row', alignItems: 'center', gap: 8, flexWrap: 'wrap' }, risk: { color: C.muted, fontSize: 13 },
  title: { fontSize: 24, lineHeight: 30, fontWeight: '800', color: C.white, marginTop: 14 }, text: { fontSize: 15, lineHeight: 22, color: C.muted, marginTop: 10 },
  actions: { marginTop: 22, gap: 12 }, pair: { flexDirection: 'row', gap: 12 }, half: { flex: 1 }, links: { flexDirection: 'row', justifyContent: 'space-around', flexWrap: 'wrap' },
  readonly: { color: C.amber, fontSize: 14, marginTop: 18 }, notes: { color: C.white, fontSize: 15, lineHeight: 22 }, muted: { color: C.muted, fontSize: 15 },
});
