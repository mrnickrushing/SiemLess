import React, { ComponentRef, forwardRef, useState } from 'react';
import { ActivityIndicator, Dimensions, Pressable, StyleSheet, Text, TextInput, TextInputProps, View } from 'react-native';
import { Ionicons } from '@expo/vector-icons';
import { LinearGradient } from 'expo-linear-gradient';
import { C, glow, MONO } from './theme';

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
    {busy ? <ActivityIndicator color={color} /> : <Text style={[u.buttonText, { color }]}>{title}</Text>}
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
        {...rest} secureTextEntry={secureTextEntry && !shown} style={u.input}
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
  buttonText: { fontFamily: MONO, fontWeight: '700', fontSize: 15, letterSpacing: 1, textTransform: 'uppercase' },
  field: { marginBottom: 16 },
  label: { fontFamily: MONO, color: C.cyan, fontSize: 12, letterSpacing: 0.6, marginBottom: 7 },
  box: { minHeight: 52, borderWidth: 1, borderLeftWidth: 3, borderColor: C.line, borderLeftColor: C.pink, backgroundColor: '#080D1BEE', flexDirection: 'row', alignItems: 'center' },
  input: { flex: 1, minHeight: 50, paddingHorizontal: 15, color: C.white, fontSize: 16 },
  eye: { width: 48, height: 48, alignItems: 'center', justifyContent: 'center' },
  hint: { color: C.muted, fontSize: 12, lineHeight: 17, marginTop: 6 },
  notice: { flexDirection: 'row', gap: 10, padding: 13, borderWidth: 1, borderLeftWidth: 3, backgroundColor: C.panel, marginBottom: 16 },
  noticeText: { flex: 1, fontSize: 13, lineHeight: 19 },
});
