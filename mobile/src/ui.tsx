import React, { ComponentRef, forwardRef, useState } from 'react';
import { ActivityIndicator, Dimensions, KeyboardAvoidingView, Modal, Pressable, RefreshControl, ScrollView, StyleSheet, Text, TextInput, TextInputProps, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { Ionicons } from '@expo/vector-icons';
import { LinearGradient } from 'expo-linear-gradient';
import { C, glow, MONO, severityColor, words } from './theme';

export type Input = ComponentRef<typeof TextInput>;

/** Neon city haze with a perspective-free grid; purely decorative, so hidden from VoiceOver. */
export function Backdrop() {
  const { width, height } = Dimensions.get('window'), step = 44, size = Math.max(width, height);
  const lines = Array.from({ length: Math.ceil(size / step) + 1 }, (_, i) => i * step);
  return <View style={StyleSheet.absoluteFill} pointerEvents="none" accessibilityElementsHidden>
    <LinearGradient colors={['#1B0B33', C.bg, '#04141F']} locations={[0, 0.48, 1]} style={StyleSheet.absoluteFill} />
    {lines.map((p) => <View key={'h' + p} style={[u.gridH, { top: p }]} />)}
    {lines.map((p) => <View key={'v' + p} style={[u.gridV, { left: p }]} />)}
    <LinearGradient colors={[C.pink + '33', 'transparent']} style={u.haze} />
  </View>;
}

/** A HUD panel: thin frame with bright corner brackets. */
export function Panel({ children, style, color = C.cyan }: { children: React.ReactNode; style?: any; color?: string }) {
  return <View style={[u.panel, style]}>{children}
    <View pointerEvents="none" style={[u.corner, { top: -1, left: -1, borderTopWidth: 2, borderLeftWidth: 2, borderColor: color }]} />
    <View pointerEvents="none" style={[u.corner, { bottom: -1, right: -1, borderBottomWidth: 2, borderRightWidth: 2, borderColor: color }]} />
  </View>;
}

export function Brand() {
  return <View style={u.brand}><View style={u.mark}><Ionicons name="aperture" size={23} color={C.cyan} /></View><Text style={u.name}>SIEM<Text style={{ color: C.cyan }}>LESS</Text></Text></View>;
}

type ButtonProps = { title: string; onPress: () => void; disabled?: boolean; busy?: boolean; kind?: 'primary' | 'secondary' | 'danger' };
export function Button({ title, onPress, disabled, busy, kind = 'primary' }: ButtonProps) {
  const off = !!disabled && !busy;
  const color = off ? C.muted : kind === 'primary' ? '#05060F' : kind === 'danger' ? C.red : C.cyan;
  return <Pressable onPress={onPress} disabled={disabled || busy} accessibilityRole="button" accessibilityLabel={title} accessibilityState={{ disabled: !!disabled, busy: !!busy }}
    style={({ pressed }) => [u.button, (off || kind !== 'primary') && u.outline, kind === 'danger' && { borderColor: C.red }, off && { borderColor: C.line }, pressed && { opacity: 0.6 }]}>
    {busy ? <ActivityIndicator color={color} /> : <Text style={[u.buttonText, { color }]} numberOfLines={1} adjustsFontSizeToFit minimumFontScale={0.7}>{title}</Text>}
    <View pointerEvents="none" style={[u.notch, (off || kind !== 'primary') && { borderLeftWidth: 1, borderColor: off ? C.line : color }]} />
  </Pressable>;
}

type FieldProps = TextInputProps & { label: string; hint?: string; error?: string };
export const Field = forwardRef<Input, FieldProps>(function Field({ label, hint, error, secureTextEntry, ...rest }, ref) {
  const [focused, setFocused] = useState(false), [shown, setShown] = useState(false);
  return <View style={u.field}>
    <Text style={u.label}>{label}</Text>
    <View style={[u.box, focused && { borderColor: C.cyan }, !!error && { borderColor: C.red }]}>
      <TextInput ref={ref} autoCapitalize="none" autoCorrect={false} accessibilityLabel={label} placeholderTextColor="#6F86A8"
        {...rest} secureTextEntry={secureTextEntry && !shown} style={[u.input, rest.multiline && { paddingTop: 14, paddingBottom: 14, maxHeight: 160 }]}
        onFocus={(e) => { setFocused(true); rest.onFocus?.(e); }} onBlur={(e) => { setFocused(false); rest.onBlur?.(e); }} />
      {secureTextEntry ? <Pressable onPress={() => setShown(!shown)} style={u.eye} accessibilityRole="button" accessibilityLabel={shown ? 'Hide ' + label : 'Show ' + label}>
        <Ionicons name={shown ? 'eye-off-outline' : 'eye-outline'} size={20} color={C.muted} /></Pressable> : null}
    </View>
    {error ? <Text style={[u.hint, { color: C.red }]}>{error}</Text> : hint ? <Text style={u.hint}>{hint}</Text> : null}
  </View>;
});

export function Notice({ text, tone = 'error' }: { text: string; tone?: 'error' | 'info' }) {
  const color = tone === 'error' ? C.red : C.cyan;
  return <View style={[u.notice, { borderColor: color + '66' }]} accessible accessibilityRole="alert" accessibilityLabel={text}><Ionicons name={tone === 'error' ? 'alert-circle-outline' : 'information-circle-outline'} size={18} color={color} /><Text style={[u.noticeText, { color: tone === 'error' ? C.red : C.white }]}>{text}</Text></View>;
}

export function Badge({ value }: { value: string }) {
  const color = severityColor(String(value).toLowerCase());
  return <View style={[u.badge, { borderColor: color + '66' }]}><Text style={[u.badgeText, { color }]}>{words(value)}</Text></View>;
}

export function Loading() { return <View style={u.empty}><ActivityIndicator color={C.cyan} accessibilityLabel="Loading" /></View>; }

export function Empty({ icon = 'file-tray-outline', title, text }: { icon?: any; title: string; text?: string }) {
  return <View style={u.empty}><Ionicons name={icon} size={36} color={C.cyan} /><Text style={u.emptyTitle}>{title}</Text>{text ? <Text style={u.emptyText}>{text}</Text> : null}</View>;
}

type ChipsProps<T extends string> = { options: readonly (readonly [T, string])[]; value: T; onChange: (v: T) => void; label?: string };
export function Chips<T extends string>({ options, value, onChange, label }: ChipsProps<T>) {
  return <ScrollView horizontal showsHorizontalScrollIndicator={false} style={{ flexGrow: 0 }} contentContainerStyle={u.chips} keyboardShouldPersistTaps="handled" accessibilityLabel={label}>
    {options.map(([v, title]) => <Pressable key={v} onPress={() => onChange(v)} style={[u.chip, value === v && u.chipOn]} accessibilityRole="button" accessibilityLabel={title} accessibilityState={{ selected: value === v }}>
      <Text style={[u.chipText, value === v && { color: '#05060F', fontWeight: '700' }]}>{title}</Text></Pressable>)}
  </ScrollView>;
}

/** A tappable row: alerts, cases, events and everything else that opens a detail screen. */
export function Row({ title, sub, meta, badge, stripe, onPress, hint }: { title: string; sub?: string | null; meta?: string; badge?: string; stripe?: string; onPress?: () => void; hint?: string }) {
  return <Pressable onPress={onPress} disabled={!onPress} style={({ pressed }) => [u.row, pressed && { opacity: 0.7 }]} accessibilityRole={onPress ? 'button' : undefined}
    accessibilityLabel={(onPress ? (hint || 'View') + ' ' : '') + title + (badge ? ', ' + words(badge) : '')}>
    <View style={[u.stripe, { backgroundColor: severityColor(String(stripe || badge || 'info').toLowerCase()) }]} /><View style={u.rowBody}>
      <View style={u.rowTop}><Text style={u.rowTitle} numberOfLines={2}>{title}</Text>{badge ? <Badge value={badge} /> : null}</View>
      {sub ? <Text style={u.rowSub} numberOfLines={2}>{sub}</Text> : null}
      {meta ? <Text style={u.meta}>{meta}</Text> : null}</View></Pressable>;
}

export function Section({ title, right, children }: { title: string; right?: React.ReactNode; children: React.ReactNode }) {
  return <View style={u.section}><View style={u.sectionHead}><Text style={u.sectionTitle} accessibilityRole="header">{title}</Text>{right}</View>{children}</View>;
}

/** Label and value pairs; the empty ones are left out. */
export function Facts({ items }: { items: [string, any][] }) {
  const shown = items.filter(([, v]) => v !== undefined && v !== null && v !== '');
  if (!shown.length) return null;
  return <Panel style={u.facts}>{shown.map(([k, v], i) => <View key={k} style={[u.fact, i === 0 && { borderTopWidth: 0 }]}><Text style={u.factKey}>{k}</Text><Text style={u.factValue} selectable>{String(v)}</Text></View>)}</Panel>;
}

export function Link({ title, onPress, color = C.cyan, disabled }: { title: string; onPress: () => void; color?: string; disabled?: boolean }) {
  return <Pressable onPress={onPress} disabled={disabled} style={u.link} accessibilityRole="button" accessibilityLabel={title}><Text style={[u.linkText, { color: disabled ? C.muted : color }]}>{title}</Text></Pressable>;
}

/** The scrolling body of a pushed screen: pull to refresh, loading and error states. */
export function Page({ children, loading, error, busy, onRefresh }: { children: React.ReactNode; loading?: boolean; error?: string; busy?: boolean; onRefresh?: () => void }) {
  return <View style={u.page}><Backdrop /><KeyboardAvoidingView style={{ flex: 1 }} behavior="padding" keyboardVerticalOffset={96}>
    <ScrollView contentContainerStyle={u.pageBody} keyboardShouldPersistTaps="handled" keyboardDismissMode="interactive"
      refreshControl={onRefresh ? <RefreshControl refreshing={!!busy && !loading} tintColor={C.cyan} onRefresh={onRefresh} /> : undefined}>
      {error ? <Pressable onPress={onRefresh} accessibilityRole="button" accessibilityLabel={error + ' Try again'}><Notice text={error + (onRefresh ? ' Tap to try again.' : '')} /></Pressable> : null}
      {loading ? (error ? null : <Loading />) : children}
    </ScrollView></KeyboardAvoidingView></View>;
}

export type Ask = { title: string; text: string; confirm: string; danger?: boolean; input?: string; required?: boolean; run: (value: string) => Promise<boolean> };
/** Asks before doing something that matters, with room for a note or a reason. Stays open if it fails. */
export function Confirm({ ask, busy, error, onClose }: { ask: Ask | null; busy: boolean; error?: string; onClose: () => void }) {
  const [value, setValue] = useState('');
  React.useEffect(() => { setValue(''); }, [ask]);
  if (!ask) return null;
  return <Modal visible transparent animationType="fade" onRequestClose={() => { if (!busy) onClose(); }}>
    <KeyboardAvoidingView style={u.veil} behavior="padding"><SafeAreaView edges={['bottom']} style={u.sheetWrap}><Panel style={u.sheet} color={ask.danger ? C.red : C.cyan}>
      <ScrollView keyboardShouldPersistTaps="handled" bounces={false}>
        <Text style={u.askTitle} accessibilityRole="header">{ask.title}</Text><Text style={u.askText}>{ask.text}</Text>
        {ask.input ? <Field label={ask.input} value={value} onChangeText={setValue} multiline autoCapitalize="sentences" autoCorrect /> : null}
        {error ? <Notice text={error} /> : null}
        <Button title={ask.confirm} kind={ask.danger ? 'danger' : 'primary'} busy={busy} disabled={!!ask.required && !value.trim()} onPress={() => { void ask.run(value.trim()).then((ok) => { if (ok) onClose(); }); }} />
        <Link title="Cancel" color={C.muted} disabled={busy} onPress={onClose} />
      </ScrollView></Panel></SafeAreaView></KeyboardAvoidingView></Modal>;
}

const u = StyleSheet.create({
  gridH: { position: 'absolute', left: 0, right: 0, height: StyleSheet.hairlineWidth, backgroundColor: C.cyan + '1F' },
  gridV: { position: 'absolute', top: 0, bottom: 0, width: StyleSheet.hairlineWidth, backgroundColor: C.cyan + '1F' },
  haze: { position: 'absolute', left: 0, right: 0, top: 0, height: 260 },
  panel: { borderWidth: 1, borderColor: C.line, backgroundColor: C.panel },
  corner: { position: 'absolute', width: 16, height: 16 },
  brand: { flexDirection: 'row', alignItems: 'center', gap: 11 },
  mark: { width: 38, height: 38, borderWidth: 1, borderColor: C.pink, alignItems: 'center', justifyContent: 'center', backgroundColor: '#170A22', transform: [{ skewX: '-6deg' }] },
  name: { color: C.white, fontWeight: '900', fontSize: 18, letterSpacing: 3, ...glow(C.cyan, 10) },
  button: { minHeight: 54, backgroundColor: C.yellow, alignItems: 'center', justifyContent: 'center', paddingHorizontal: 18, overflow: 'hidden' },
  outline: { backgroundColor: '#07101F', borderWidth: 1, borderColor: C.cyan },
  notch: { position: 'absolute', right: -13, bottom: -13, width: 26, height: 26, backgroundColor: C.bg, transform: [{ rotate: '45deg' }] },
  buttonText: { fontFamily: MONO, fontWeight: '700', fontSize: 15, letterSpacing: 1, textTransform: 'uppercase', textAlign: 'center' },
  field: { marginBottom: 16 },
  label: { fontFamily: MONO, color: C.cyan, fontSize: 12, letterSpacing: 0.6, marginBottom: 7 },
  box: { minHeight: 52, borderWidth: 1, borderLeftWidth: 3, borderColor: C.line, borderLeftColor: C.pink, backgroundColor: '#080D1BEE', flexDirection: 'row', alignItems: 'center' },
  input: { flex: 1, minHeight: 50, paddingHorizontal: 15, color: C.white, fontSize: 16 },
  eye: { width: 48, height: 48, alignItems: 'center', justifyContent: 'center' },
  hint: { color: C.muted, fontSize: 12, lineHeight: 17, marginTop: 6 },
  notice: { flexDirection: 'row', gap: 10, padding: 13, borderWidth: 1, borderLeftWidth: 3, backgroundColor: C.panel, marginBottom: 16 },
  noticeText: { flex: 1, fontSize: 13, lineHeight: 19 },
  badge: { borderWidth: 1, paddingHorizontal: 8, paddingVertical: 3 }, badgeText: { fontFamily: MONO, fontSize: 12 },
  empty: { flex: 1, minHeight: 220, alignItems: 'center', justifyContent: 'center', gap: 10, paddingHorizontal: 20 }, emptyTitle: { color: C.white, fontSize: 17, fontWeight: '700', textAlign: 'center' }, emptyText: { color: C.muted, fontSize: 14, lineHeight: 20, textAlign: 'center' },
  chips: { paddingHorizontal: 18, paddingBottom: 12, gap: 8 }, chip: { minHeight: 44, paddingHorizontal: 15, borderWidth: 1, borderColor: C.line, backgroundColor: C.panel, justifyContent: 'center' }, chipOn: { backgroundColor: C.yellow, borderColor: C.yellow }, chipText: { fontFamily: MONO, color: C.white, fontSize: 13 },
  row: { borderWidth: 1, borderColor: C.line, backgroundColor: C.panel, overflow: 'hidden', flexDirection: 'row' }, stripe: { width: 4 }, rowBody: { flex: 1, padding: 14 }, rowTop: { flexDirection: 'row', alignItems: 'flex-start', justifyContent: 'space-between', gap: 10 },
  rowTitle: { flex: 1, color: C.white, fontSize: 16, lineHeight: 21, fontWeight: '700' }, rowSub: { color: C.muted, fontSize: 13, lineHeight: 18, marginTop: 6 }, meta: { fontFamily: MONO, color: C.muted, fontSize: 12, marginTop: 8 },
  section: { marginTop: 26, gap: 10 }, sectionHead: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', minHeight: 24 }, sectionTitle: { fontFamily: MONO, color: C.cyan, fontSize: 14 },
  facts: { paddingHorizontal: 16 }, fact: { paddingVertical: 12, borderTopWidth: 1, borderTopColor: '#1D2A3E' }, factKey: { fontFamily: MONO, color: C.cyan, fontSize: 12 }, factValue: { color: C.white, fontSize: 15, lineHeight: 21, marginTop: 4 },
  link: { minHeight: 44, alignItems: 'center', justifyContent: 'center', paddingHorizontal: 8 }, linkText: { fontSize: 15, fontWeight: '600' },
  page: { flex: 1, backgroundColor: C.bg }, pageBody: { padding: 18, paddingBottom: 48, width: '100%', maxWidth: 760, alignSelf: 'center', flexGrow: 1 },
  veil: { flex: 1, justifyContent: 'flex-end', backgroundColor: '#000000B3' }, sheetWrap: { width: '100%', maxWidth: 620, alignSelf: 'center', maxHeight: '90%', padding: 12 }, sheet: { padding: 20, backgroundColor: '#0B1020', flexShrink: 1 },
  askTitle: { color: C.white, fontSize: 19, fontWeight: '800' }, askText: { color: C.muted, fontSize: 15, lineHeight: 21, marginTop: 10, marginBottom: 18 },
});
