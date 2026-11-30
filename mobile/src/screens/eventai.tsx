import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AppState, StyleSheet, Text, View } from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { NotData, NotFound, SessionExpired } from '../api';
import { call, get, useAction, useMe } from '../data';
import { useNav } from '../nav';
import { ago, C, glow, MONO, words } from '../theme';
import { Badge, Button, Link, Notice, Panel, Row, Section } from '../ui';

const URGENCY: Record<string, [string, string]> = { now: ['Fix now', C.red], today: ['Fix today', C.amber], soon: ['Fix soon', C.yellow], none: ['Nothing to fix', C.green] };
const POLL_MS = 2500;

/** One button that asks what an event is, what to fix and how. The server keeps the answer, so it is asked once. */
export function EventAI({ id, start }: { id: string; start?: boolean }) {
  const { session, canWrite, ended } = useMe(), nav = useNav(), act = useAction();
  const [d, setD] = useState<any>(null), [old, setOld] = useState(false), [problem, setProblem] = useState('');
  const path = '/ai/events/' + encodeURIComponent(id) + '/triage', alive = useRef(true), started = useRef(false);
  const load = useCallback(async () => {
    try { const r = await get(path); if (alive.current) { setD(r); setProblem(''); } } catch (e: any) {
      if (!alive.current) return;
      if (e instanceof SessionExpired) ended(e.message);
      else if (e instanceof NotData || e instanceof NotFound) setOld(true); // a server from before this
      else setProblem(e?.message || 'Could not load the AI triage.');
    }
  }, [path, ended]);
  useEffect(() => { alive.current = true; void load(); return () => { alive.current = false; }; }, [load]);
  const running = d?.status === 'running';
  useEffect(() => {
    if (!running) return;
    const t = setInterval(() => { if (AppState.currentState !== 'background') void load(); }, POLL_MS);
    return () => clearInterval(t);
  }, [running, load]);
  const run = useCallback((again: boolean) => act.run('run', async () => { const r = await call('POST', path + (again ? '?again=true' : '')); if (alive.current) setD(r); }), [act.run, path]);
  // Opened with the quick button: ask right away, unless there is an answer already.
  useEffect(() => { if (start && d && !started.current) { started.current = true; if (d.status === 'none' || d.status === 'failed') if (canWrite && d.available) void run(false); } }, [start, d, canWrite, run]);

  if (old) return start ? <Section title="AI triage"><Text style={a.muted}>Your server does not have AI triage for events yet. It needs an update.</Text></Section> : null;
  const r = d?.result, trouble = act.error || (d?.status === 'failed' ? d.error : '') || problem;
  return <Section title="AI triage">
    {running ? <Panel style={a.card} color={C.pink}><Text style={[a.head, glow(C.pink)]} accessibilityLiveRegion="polite">Looking at this event</Text><Text style={a.muted}>This takes about half a minute. You can leave and come back.</Text></Panel> : null}
    {trouble && !running ? <View style={{ marginBottom: 12 }}><Notice text={trouble} /></View> : null}
    {!running && !r && d ? !d.available ? <Text style={a.muted}>AI triage is not set up on this server.</Text>
      : canWrite ? <Button title="Explain and fix" busy={act.busy === 'run'} onPress={() => void run(false)} />
        : <Text style={a.muted}>{session.demo ? 'The demo is read-only.' : 'Nobody has asked the AI about this event yet. Your account is read-only.'}</Text> : null}
    {problem && !d ? <Link title="Try again" onPress={() => void load()} /> : null}
    {r && !running ? <>
      <Panel style={a.card} color={(URGENCY[r.urgency] || URGENCY.none)[1]}>
        <View style={a.row}><Badge value={r.verdict} /><Text style={[a.urgency, { color: (URGENCY[r.urgency] || URGENCY.none)[1] }]}>{(URGENCY[r.urgency] || URGENCY.none)[0]}</Text></View>
        <Text style={a.head} selectable accessibilityRole="header">{r.headline}</Text>
        {r.tampering ? <View style={{ marginTop: 12 }}><Notice text="This event, or one around it, contains text that tries to instruct an AI. Be careful with this answer." /></View> : null}
        <Part title="What it is" text={r.what_it_is} /><Part title="Why it matters" text={r.why_it_matters} />
        {r.what_to_fix.length ? <><Text style={a.label} accessibilityRole="header">What to fix</Text>{r.what_to_fix.map((f: any, i: number) => <View key={i} style={a.fix}><Text style={a.target} selectable>{f.target}</Text><Text style={a.text} selectable>{f.problem}</Text></View>)}</> : null}
        {r.check_first.length ? <><Text style={a.label} accessibilityRole="header">Check first</Text>{r.check_first.map((t: string, i: number) => <View key={i} style={a.row}><Ionicons name="search-outline" size={15} color={C.cyan} style={{ marginTop: 3 }} /><Text style={[a.text, a.grow]} selectable>{t}</Text></View>)}</> : null}
        {r.how_to_fix.length ? <><Text style={a.label} accessibilityRole="header">How to fix it</Text>{r.how_to_fix.map((s: any, i: number) => <View key={i} style={a.step}><Text style={a.number}>{i + 1}</Text><View style={a.grow}><Text style={a.text} selectable>{s.step}</Text>
          {s.command ? <Text style={a.command} selectable>{s.command}</Text> : null}{s.caution ? <Text style={a.caution} selectable>{s.caution}</Text> : null}</View></View>)}</> : null}
        <Text style={a.foot}>{words(r.confidence)} confidence. Written by AI from this event{r.nearby_events ? ' and ' + r.nearby_events + ' around it' : ''}, {ago(d.finished_at)}. Nothing was changed. Check before you act.</Text>
      </Panel>
      {r.alerts.map((x: any) => <Row key={x.id} title={x.title} badge={x.severity} meta="Open the alert to respond" onPress={() => nav.push('Alert', { id: x.id })} />)}
      {canWrite && d.available ? <Link title={act.busy === 'run' ? 'Asking' : 'Ask again'} disabled={!!act.busy} onPress={() => void run(true)} /> : null}
    </> : null}
  </Section>;
}

const Part = ({ title, text }: { title: string; text: string }) => (text ? <><Text style={a.label} accessibilityRole="header">{title}</Text><Text style={a.text} selectable>{text}</Text></> : null);

const a = StyleSheet.create({
  card: { padding: 16 }, row: { flexDirection: 'row', gap: 10, alignItems: 'flex-start', marginTop: 2 }, grow: { flex: 1 },
  urgency: { fontFamily: MONO, fontSize: 13, paddingTop: 3 }, head: { color: C.white, fontSize: 18, lineHeight: 24, fontWeight: '800', marginTop: 8 },
  label: { fontFamily: MONO, color: C.cyan, fontSize: 13, marginTop: 18, marginBottom: 6 }, text: { color: C.white, fontSize: 15, lineHeight: 22 }, muted: { color: C.muted, fontSize: 14, lineHeight: 20, marginTop: 4 },
  fix: { borderLeftWidth: 2, borderLeftColor: C.pink, paddingLeft: 12, marginTop: 6 }, target: { fontFamily: MONO, color: C.pink, fontSize: 14 },
  step: { flexDirection: 'row', gap: 12, marginTop: 8 }, number: { fontFamily: MONO, color: C.yellow, fontSize: 15, lineHeight: 22, minWidth: 18 },
  command: { fontFamily: MONO, color: C.cyan, fontSize: 13, lineHeight: 19, backgroundColor: '#05060F', borderWidth: 1, borderColor: C.line, padding: 10, marginTop: 8 }, caution: { color: C.amber, fontSize: 13, lineHeight: 19, marginTop: 6 },
  foot: { color: C.muted, fontSize: 12, lineHeight: 18, marginTop: 18 },
});
