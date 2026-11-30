import React, { useState } from 'react';
import { KeyboardAvoidingView, Modal, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { Ionicons } from '@expo/vector-icons';
import { deleteAccount, Session, SessionExpired } from './api';
import { C, MONO } from './theme';
import { Button, Field, Notice, Panel } from './ui';

type Props = { visible: boolean; session: Session; onClose: () => void; onSignOut: () => void; onEnded: (message: string, start?: 'welcome') => void };

export function Account({ visible, session, onClose, onSignOut, onEnded }: Props) {
  const [deleting, setDeleting] = useState(false), [password, setPassword] = useState(''), [busy, setBusy] = useState(false), [error, setError] = useState('');
  const close = () => { if (busy) return; setDeleting(false); setPassword(''); setError(''); onClose(); };
  const remove = async () => {
    setBusy(true); setError('');
    try { await deleteAccount(password); onEnded('Your account was deleted.', 'welcome'); } catch (e: any) {
      if (e instanceof SessionExpired) onEnded(e.message); else setError(e?.message || 'The account could not be deleted.');
    } finally { setBusy(false); setPassword(''); }
  };
  return <Modal visible={visible} animationType="slide" presentationStyle="pageSheet" onRequestClose={close}><SafeAreaView style={c.safe} edges={['bottom']}>
    <View style={c.head}><Text style={c.title} accessibilityRole="header">Account</Text><Pressable onPress={close} style={c.icon} accessibilityRole="button" accessibilityLabel="Close account"><Ionicons name="close" size={23} color={C.muted} /></Pressable></View>
    <KeyboardAvoidingView style={{ flex: 1 }} behavior="padding"><ScrollView contentContainerStyle={c.body} keyboardShouldPersistTaps="handled">
      <Panel style={c.card}><Row label="Signed in as" value={session.demo ? 'Demo visitor (read-only)' : session.username} /><Row label="Server" value={session.api_url.replace(/^https:\/\//, '')} last /></Panel>
      <Button title={session.demo ? 'Leave the demo' : 'Sign out'} kind="secondary" onPress={onSignOut} disabled={busy} />
      {session.demo ? null : !deleting
        ? <Pressable onPress={() => setDeleting(true)} style={c.link} accessibilityRole="button"><Text style={c.linkText}>Delete account</Text></Pressable>
        : <Panel style={c.danger} color={C.red}>
          <Text style={c.dangerTitle}>Delete this account?</Text>
          <Text style={c.text}>This permanently removes your account, its API tokens and its sessions from the server. Records of past activity stay in your organization's audit log.</Text>
          <Field label="Confirm your password" value={password} onChangeText={setPassword} secureTextEntry textContentType="password" autoComplete="current-password" />
          {error ? <Notice text={error} /> : null}
          <Button title="Delete permanently" kind="danger" onPress={() => void remove()} disabled={!password} busy={busy} />
          <Pressable onPress={() => { setDeleting(false); setPassword(''); setError(''); }} disabled={busy} style={c.link} accessibilityRole="button"><Text style={[c.linkText, { color: C.muted }]}>Keep my account</Text></Pressable>
        </Panel>}
    </ScrollView></KeyboardAvoidingView>
  </SafeAreaView></Modal>;
}

function Row({ label, value, last }: { label: string; value: string; last?: boolean }) {
  return <View style={[c.row, last && { borderBottomWidth: 0 }]}><Text style={c.label}>{label}</Text><Text style={c.value} numberOfLines={2}>{value}</Text></View>;
}

const c = StyleSheet.create({
  safe: { flex: 1, backgroundColor: C.bg },
  head: { height: 60, paddingLeft: 22, paddingRight: 10, flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', borderBottomWidth: 1, borderBottomColor: C.line },
  title: { color: C.white, fontSize: 18, fontWeight: '800' },
  icon: { width: 44, height: 44, alignItems: 'center', justifyContent: 'center' },
  body: { padding: 22, width: '100%', maxWidth: 560, alignSelf: 'center' },
  card: { paddingHorizontal: 16, marginBottom: 20 },
  row: { paddingVertical: 14, borderBottomWidth: 1, borderBottomColor: C.line },
  label: { fontFamily: MONO, color: C.cyan, fontSize: 12 },
  value: { color: C.white, fontSize: 15, fontWeight: '600', marginTop: 4 },
  link: { minHeight: 48, alignItems: 'center', justifyContent: 'center', marginTop: 8 },
  linkText: { color: C.red, fontSize: 15, fontWeight: '600' },
  danger: { marginTop: 24, padding: 16 },
  dangerTitle: { color: C.white, fontSize: 17, fontWeight: '800' },
  text: { color: C.muted, fontSize: 14, lineHeight: 20, marginTop: 8, marginBottom: 18 },
});
