import React, { useEffect, useRef, useState } from 'react';
import { Keyboard, KeyboardAvoidingView, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { Ionicons } from '@expo/vector-icons';
import { lastServer, NeedsMore, register, Session, signIn, startDemo } from './api';
import { C, glow, MONO } from './theme';
import { Backdrop, Brand, Button, Field, Input, Notice } from './ui';

type Step = 'welcome' | 'signin' | 'register';
type Done = (session: Session) => void;

/** Everything before a session exists. `notice` explains why someone landed here (e.g. the session ended). */
export function Auth({ onDone, notice, start = 'welcome' }: { onDone: Done; notice?: string; start?: Step }) {
  const [step, setStep] = useState<Step>(start), [server, setServer] = useState('');
  useEffect(() => { void lastServer().then((v) => setServer((old) => old || v)); }, []);
  const go = (next: Step) => { Keyboard.dismiss(); setStep(next); };
  if (step === 'welcome') return <Welcome onDone={onDone} go={go} notice={notice} />;
  const shared = { server, setServer, onDone, go };
  return step === 'signin' ? <SignIn {...shared} notice={notice} /> : <Register {...shared} />;
}

function Screen({ back, children }: { back?: () => void; children: React.ReactNode }) {
  return <View style={[a.fill, { backgroundColor: C.bg }]}><Backdrop /><SafeAreaView style={a.fill}>
    <View style={a.top}>{back ? <Pressable onPress={back} style={a.back} accessibilityRole="button" accessibilityLabel="Back"><Ionicons name="chevron-back" size={26} color={C.white} /></Pressable> : <View style={a.back} />}</View>
    <KeyboardAvoidingView style={a.fill} behavior="padding"><ScrollView contentContainerStyle={a.body} keyboardShouldPersistTaps="handled" keyboardDismissMode="interactive">{children}</ScrollView></KeyboardAvoidingView>
  </SafeAreaView></View>;
}

function Welcome({ onDone, go, notice }: { onDone: Done; go: (s: Step) => void; notice?: string }) {
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  const demo = async () => {
    setBusy(true); setError('');
    try { onDone(await startDemo()); } catch (e: any) { setError(e?.message || 'The demo is not available right now.'); setBusy(false); }
  };
  return <Screen><View style={a.hero}>
    <Brand />
    <Text style={a.kicker}>// security operations</Text>
    <Text style={a.display} accessibilityRole="header">Stay ahead{'\n'}of the <Text style={{ color: C.cyan, ...glow(C.cyan, 18) }}>signal.</Text></Text>
    <Text style={a.lead}>Alerts, cases and event volume from the SiemLess server your team runs.</Text>
  </View>
    {error ? <Notice text={error} /> : notice ? <Notice text={notice} tone="info" /> : null}
    <View style={a.actions}>
      <Button title="Sign in" onPress={() => go('signin')} disabled={busy} />
      <Button title="Create an account" kind="secondary" onPress={() => go('register')} disabled={busy} />
      <Button title="Explore the demo" kind="secondary" onPress={() => void demo()} busy={busy} />
    </View>
    <Text style={a.foot}>The demo is read-only and uses sample data. No account needed.</Text>
  </Screen>;
}

type FormProps = { server: string; setServer: (v: string) => void; onDone: Done; go: (s: Step) => void };

function SignIn({ server, setServer, onDone, go, notice }: FormProps & { notice?: string }) {
  const [username, setUsername] = useState(''), [password, setPassword] = useState(''), [otp, setOtp] = useState(''), [organization, setOrganization] = useState('');
  const [needs, setNeeds] = useState<{ otp?: boolean; organization?: boolean }>({}), [busy, setBusy] = useState(false), [error, setError] = useState(''), [info, setInfo] = useState(notice || '');
  const user = useRef<Input>(null), pass = useRef<Input>(null);
  const ready = !!server.trim() && !!username.trim() && !!password && (!needs.otp || !!otp.trim()) && (!needs.organization || !!organization.trim());
  const submit = async () => {
    if (!ready || busy) return;
    setBusy(true); setError(''); setInfo('');
    try {
      onDone(await signIn(server, { username: username.trim(), password, otp: otp.trim() || undefined, organization: organization.trim() || undefined }));
    } catch (e: any) {
      if (e instanceof NeedsMore) {
        const again = needs[e.field];
        setNeeds((n) => ({ ...n, [e.field]: true }));
        if (again) setError(e.message); else setInfo(e.message);
      } else setError(e?.message || 'Could not sign in.');
      setBusy(false);
    }
  };
  return <Screen back={() => go('welcome')}>
    <Text style={a.title} accessibilityRole="header">Sign in</Text>
    <Text style={a.lead}>Use the account you have on your SiemLess server.</Text>
    {info ? <Notice text={info} tone="info" /> : null}
    <Field label="Server address" value={server} onChangeText={setServer} placeholder="siem.example.com" keyboardType="url" textContentType="URL" returnKeyType="next" onSubmitEditing={() => user.current?.focus()} submitBehavior="submit" />
    <Field ref={user} label="Username" value={username} onChangeText={setUsername} textContentType="username" autoComplete="username" returnKeyType="next" onSubmitEditing={() => pass.current?.focus()} submitBehavior="submit" />
    <Field ref={pass} label="Password" value={password} onChangeText={setPassword} secureTextEntry textContentType="password" autoComplete="current-password" returnKeyType="go" onSubmitEditing={() => void submit()} />
    {needs.organization ? <Field label="Organization" value={organization} onChangeText={setOrganization} placeholder="Organization slug" autoFocus returnKeyType="go" onSubmitEditing={() => void submit()} /> : null}
    {needs.otp ? <Field label="MFA or recovery code" value={otp} onChangeText={setOtp} textContentType="oneTimeCode" autoComplete="one-time-code" autoFocus returnKeyType="go" onSubmitEditing={() => void submit()} /> : null}
    {error ? <Notice text={error} /> : null}
    <Button title="Sign in" onPress={() => void submit()} disabled={!ready} busy={busy} />
    <Swap text="Have an invite code?" action="Create an account" onPress={() => go('register')} />
    <Text style={a.foot}>Forgot your password? Your server's administrator can set a new one.</Text>
  </Screen>;
}

function Register({ server, setServer, onDone, go }: FormProps) {
  const [code, setCode] = useState(''), [username, setUsername] = useState(''), [password, setPassword] = useState(''), [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  const refs = { code: useRef<Input>(null), user: useRef<Input>(null), pass: useRef<Input>(null), confirm: useRef<Input>(null) };
  const onCode = (v: string) => setCode((v.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 16).match(/.{1,4}/g) || []).join('-'));
  const bytes = encodeURIComponent(password).replace(/%[0-9A-F]{2}/g, '_').length;
  const weak = password.length > 0 && password.length < 12, long = bytes > 72, differs = confirm.length > 0 && confirm !== password;
  const badName = username.trim().length > 0 && !/^[A-Za-z0-9][A-Za-z0-9._+-]{2,63}$/.test(username.trim());
  const ready = !!server.trim() && code.length === 19 && !!username.trim() && !badName && password.length >= 12 && !long && confirm === password;
  const submit = async () => {
    if (!ready || busy) return;
    setBusy(true); setError('');
    try { onDone(await register(server, { code, username: username.trim(), password })); } catch (e: any) { setError(e?.message || 'The account could not be created.'); setBusy(false); }
  };
  const next = (r: React.RefObject<Input | null>) => ({ returnKeyType: 'next' as const, submitBehavior: 'submit' as const, onSubmitEditing: () => r.current?.focus() });
  return <Screen back={() => go('welcome')}>
    <Text style={a.title} accessibilityRole="header">Create an account</Text>
    <Text style={a.lead}>Your server's administrator issues invite codes from Settings in the web console.</Text>
    <Field label="Server address" value={server} onChangeText={setServer} placeholder="siem.example.com" keyboardType="url" textContentType="URL" {...next(refs.code)} />
    <Field ref={refs.code} label="Invite code" value={code} onChangeText={onCode} placeholder="XXXX-XXXX-XXXX-XXXX" autoCapitalize="characters" {...next(refs.user)} />
    <Field ref={refs.user} label="Username" value={username} onChangeText={setUsername} textContentType="username" autoComplete="username-new" error={badName ? 'Use 3 to 64 letters, digits or . _ + -' : undefined} {...next(refs.pass)} />
    <Field ref={refs.pass} label="Password" value={password} onChangeText={setPassword} secureTextEntry textContentType="newPassword" autoComplete="new-password" hint="At least 12 characters." error={weak ? (12 - password.length) + ' more character' + (password.length === 11 ? '' : 's') + ' needed' : long ? 'That password is too long.' : undefined} {...next(refs.confirm)} />
    <Field ref={refs.confirm} label="Confirm password" value={confirm} onChangeText={setConfirm} secureTextEntry textContentType="newPassword" autoComplete="new-password" error={differs ? 'The passwords do not match.' : undefined} returnKeyType="go" onSubmitEditing={() => void submit()} />
    {error ? <Notice text={error} /> : null}
    <Button title="Create account" onPress={() => void submit()} disabled={!ready} busy={busy} />
    <Swap text="Already have an account?" action="Sign in" onPress={() => go('signin')} />
  </Screen>;
}

function Swap({ text, action, onPress }: { text: string; action: string; onPress: () => void }) {
  return <Pressable onPress={onPress} style={a.swap} accessibilityRole="button" accessibilityLabel={text + ' ' + action}><Text style={a.swapText}>{text} <Text style={{ color: C.cyan, fontWeight: '700' }}>{action}</Text></Text></Pressable>;
}

const a = StyleSheet.create({
  fill: { flex: 1 },
  top: { height: 48, justifyContent: 'center', paddingHorizontal: 12 },
  back: { width: 44, height: 44, alignItems: 'center', justifyContent: 'center' },
  body: { flexGrow: 1, paddingHorizontal: 26, paddingBottom: 28, width: '100%', maxWidth: 520, alignSelf: 'center' },
  hero: { flex: 1, justifyContent: 'center', paddingVertical: 32 },
  display: { fontSize: 43, lineHeight: 48, fontWeight: '800', color: C.white, letterSpacing: -1, marginTop: 10, ...glow(C.pink, 16) },
  kicker: { fontFamily: MONO, color: C.pink, fontSize: 13, letterSpacing: 1.2, marginTop: 34 },
  title: { fontSize: 32, fontWeight: '800', color: C.white, letterSpacing: -0.4, ...glow(C.cyan, 14) },
  lead: { fontSize: 15, lineHeight: 22, color: C.muted, marginTop: 10, marginBottom: 24 },
  actions: { gap: 12 },
  foot: { fontSize: 12, lineHeight: 18, textAlign: 'center', color: C.muted, marginTop: 18 },
  swap: { minHeight: 48, alignItems: 'center', justifyContent: 'center', marginTop: 10 },
  swapText: { color: C.muted, fontSize: 14 },
});
