import React, { useState } from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { call, changed, get, NotFoundSafe, useAction, useLoad, useMe } from '../data';
import { ScreenProps } from '../nav';
import { ago, C, MONO, when } from '../theme';
import { Ask, Badge, Button, Chips, Confirm, Facts, Field, Link, Notice, Page, Section } from '../ui';
import { AlertRow, EventRow } from './lists';
import { s } from './alert';

const STATUSES = [['open', 'Open'], ['investigating', 'Investigating'], ['contained', 'Contained'], ['resolved', 'Resolved'], ['closed', 'Closed']] as const;
const SHOWN = 20;

async function loadCase(path: string) {
  const [c, tasks, comments] = await Promise.all([get(path), get(path + '/tasks'), get(path + '/comments')]);
  // The case only lists ids. A linked record that has since been deleted is skipped.
  const [alerts, events] = await Promise.all([
    Promise.all(c.linked_alerts.slice(0, SHOWN).map((a: any) => NotFoundSafe('/alerts/' + encodeURIComponent(a.alert_id)))),
    Promise.all(c.linked_events.slice(0, SHOWN).map((e: any) => NotFoundSafe('/events/' + encodeURIComponent(e.event_id)))),
  ]);
  return { ...c, tasks, comments, alerts: alerts.filter(Boolean), events: events.filter(Boolean).sort((x: any, y: any) => (x.timestamp < y.timestamp ? -1 : 1)) };
}

export function CaseScreen({ route }: ScreenProps<'Case'>) {
  const id = route.params.id, path = '/cases/' + encodeURIComponent(id), { session, canWrite } = useMe();
  const { data: c, setData, error, busy, reload } = useLoad<any>(path, loadCase);
  const act = useAction();
  const [ask, setAsk] = useState<Ask | null>(null), [task, setTask] = useState(''), [comment, setComment] = useState('');
  const merge = (patch: any) => setData((old: any) => old && { ...old, ...patch });
  const save = (name: string, body: any) => act.run(name, async () => { const r = await call('PATCH', path, body); merge(r); changed({ id, patch: r }); });
  const setStatus = (v: (typeof STATUSES)[number][0]) => {
    if (act.busy || v === c.status) return;
    act.setError('');
    if (v === 'open' || v === 'investigating') { void save('status', { status: v }); return; }
    setAsk({ title: 'Mark as ' + v + '?', text: 'Say what was found or done. The reason is kept with the case.', confirm: 'Mark as ' + v, input: 'Reason', required: true, run: (reason) => save('status', { status: v, resolution_reason: reason }) });
  };
  const toggle = (t: any) => act.run('task' + t.id, async () => { const r = await call('PATCH', path + '/tasks/' + t.id, { completed: !t.completed }); setData((old: any) => old && { ...old, tasks: old.tasks.map((x: any) => (x.id === r.id ? r : x)) }); });
  const addTask = () => act.run('addTask', async () => { const r = await call('POST', path + '/tasks', { title: task.trim() }); setTask(''); setData((old: any) => old && { ...old, tasks: [...old.tasks, r] }); });
  const addComment = () => act.run('comment', async () => { const r = await call('POST', path + '/comments', { body: comment.trim(), author: session.username }); setComment(''); setData((old: any) => old && { ...old, comments: [...old.comments, r] }); });
  const mine = c?.assigned_to === session.username, open = c ? c.tasks.filter((t: any) => !t.completed).length : 0;
  return <Page loading={!c} error={error} busy={busy} onRefresh={() => void reload()}>{c ? <>
    <View style={s.badges}><Badge value={c.severity} /><Badge value={c.status} /></View>
    <Text style={s.title} selectable accessibilityRole="header">{c.title}</Text>
    {c.description ? <Text style={s.text} selectable>{c.description}</Text> : null}
    {act.error && !ask ? <View style={{ marginTop: 14 }}><Notice text={act.error} /></View> : null}
    {canWrite ? <Section title="Status" right={<Link title={mine ? 'Unassign me' : 'Assign to me'} disabled={!!act.busy} onPress={() => void save('assign', { assigned_to: mine ? null : session.username })} />}><View style={k.bleed}><Chips label="Status" options={STATUSES} value={c.status} onChange={setStatus} /></View></Section>
      : <Text style={s.readonly}>{session.demo ? 'The demo is read-only.' : 'Your account is read-only.'}</Text>}
    <Section title="Details"><Facts items={[['Assigned to', c.assigned_to || 'Nobody'], ['Opened by', c.created_by], ['Opened', when(c.created_at)], ['Updated', when(c.updated_at)], ['Closed', when(c.closed_at)], ['Closing reason', c.resolution_reason]]} /></Section>
    <Section title={'Tasks' + (c.tasks.length ? ' (' + open + ' open)' : '')}>
      {c.tasks.map((t: any) => <Pressable key={t.id} onPress={() => void toggle(t)} disabled={!canWrite || !!act.busy} style={k.task} accessibilityRole="checkbox" accessibilityLabel={t.title} accessibilityState={{ checked: t.completed, disabled: !canWrite }}>
        <Ionicons name={t.completed ? 'checkbox' : 'square-outline'} size={24} color={t.completed ? C.green : C.cyan} /><View style={{ flex: 1 }}><Text style={[k.taskText, t.completed && k.doneText]}>{t.title}</Text>
          <Text style={k.small}>{[t.completed ? 'done by ' + t.completed_by : t.due_at ? 'due ' + when(t.due_at) : '', t.assigned_to].filter(Boolean).join('  ·  ') || 'added by ' + t.created_by}</Text></View></Pressable>)}
      {!c.tasks.length && !canWrite ? <Text style={s.muted}>No tasks.</Text> : null}
      {canWrite ? <View><Field label="New task" value={task} onChangeText={setTask} autoCapitalize="sentences" autoCorrect maxLength={500} returnKeyType="done" onSubmitEditing={() => { if (task.trim()) void addTask(); }} /><Button title="Add task" kind="secondary" busy={act.busy === 'addTask'} disabled={!task.trim() || !!act.busy} onPress={() => void addTask()} /></View> : null}
    </Section>
    {c.alerts.length ? <Section title={'Alerts (' + c.linked_alerts.length + ')'}>{c.alerts.map((a: any) => <AlertRow key={a.id} row={a} />)}</Section> : null}
    {c.events.length ? <Section title={'Timeline' + (c.linked_events.length > c.events.length ? ' (' + c.events.length + ' of ' + c.linked_events.length + ' events)' : '')}>{c.events.map((e: any) => <EventRow key={e.id} row={e} />)}</Section> : null}
    <Section title={'Comments' + (c.comments.length ? ' (' + c.comments.length + ')' : '')}>
      {c.comments.map((m: any) => <View key={m.id} style={k.comment}><Text style={k.small}>{m.author}  ·  {ago(m.created_at)}</Text><Text style={k.body} selectable>{m.body}</Text></View>)}
      {!c.comments.length && !canWrite ? <Text style={s.muted}>No comments.</Text> : null}
      {canWrite ? <View><Field label="New comment" value={comment} onChangeText={setComment} multiline autoCapitalize="sentences" autoCorrect maxLength={20000} /><Button title="Add comment" kind="secondary" busy={act.busy === 'comment'} disabled={!comment.trim() || !!act.busy} onPress={() => void addComment()} /></View> : null}
    </Section>
    <Confirm ask={ask} busy={!!act.busy} error={act.error} onClose={() => setAsk(null)} />
  </> : null}</Page>;
}

const k = StyleSheet.create({
  bleed: { marginHorizontal: -18 },
  task: { flexDirection: 'row', gap: 12, minHeight: 52, alignItems: 'center', borderWidth: 1, borderColor: C.line, backgroundColor: C.panel, padding: 12 }, taskText: { color: C.white, fontSize: 15, lineHeight: 20 }, doneText: { color: C.muted, textDecorationLine: 'line-through' },
  small: { fontFamily: MONO, color: C.muted, fontSize: 12, marginTop: 2 }, comment: { borderLeftWidth: 3, borderColor: C.pink, backgroundColor: C.panel, padding: 14 }, body: { color: C.white, fontSize: 15, lineHeight: 21, marginTop: 6 },
});
