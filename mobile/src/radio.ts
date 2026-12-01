import type { Near } from './lan';

/** The radio's answer, taken apart (radio/main/frame.h says how it is put together). All of it comes from strangers' routers. */
const SECURITY = ['Open', 'WEP, broken', 'WPA, outdated', 'WPA2', 'WPA and WPA2', 'WPA with accounts', 'WPA3', 'WPA2 and WPA3', 'Encrypted without a password'];
export type Heard = Near & { security: string };

const unbase64 = (s: string): number[] => {
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', out: number[] = [];
  let bits = 0, n = 0;
  for (const c of s.replace(/=+$/, '')) { const v = abc.indexOf(c); if (v < 0) return []; bits = ((bits << 6) | v) & 0xffff; n += 6; if (n >= 8) { n -= 8; out.push((bits >> n) & 255); } }
  return out;
};
/** UTF-8 as routers send it, which may be anything. What is no text is left out, and so is what would turn text around. */
function name(b: number[]): string {
  let out = '';
  for (let i = 0; i < b.length;) {
    const c = b[i], n = c < 0x80 ? 0 : c >= 0xc2 && c < 0xe0 ? 1 : c >= 0xe0 && c < 0xf0 ? 2 : c >= 0xf0 && c < 0xf5 ? 3 : -1;
    let v = n < 1 ? c : c & (0x3f >> n), ok = n >= 0 && i + n < b.length;
    for (let k = 1; ok && k <= n; k++) { ok = (b[i + k] & 0xc0) === 0x80; v = (v << 6) | (b[i + k] & 0x3f); }
    if (ok && n === 2 && (v < 0x800 || (v >= 0xd800 && v < 0xe000))) ok = false;
    if (ok && n === 3 && (v < 0x10000 || v > 0x10ffff)) ok = false;
    if (ok) out += String.fromCodePoint(v);
    i += ok ? n + 1 : 1;
  }
  return out.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}]/gu, '').trim();
}

export function heard(frames: string[], round: number): Heard[] {
  const out = new Map<string, Heard>();
  let ended = false;
  for (const f of frames.slice(0, 256)) {
    const b = unbase64(f);
    if (b[1] !== round) continue;
    if (b[0] === 3) throw new Error('The radio could not scan (' + (b[2] ?? 0) + ').');
    if (b[0] === 2) { ended = true; break; }
    if (b[0] !== 1 || b.length < 12 || b[11] > 32 || b.length !== 12 + b[11]) continue;
    const bssid = b.slice(2, 8).map((x) => x.toString(16).padStart(2, '0')).join(':');
    out.set(bssid, { ssid: name(b.slice(12)), bssid, rssi: b[8] > 127 ? b[8] - 256 : null, channel: b[9] || null, security: SECURITY[b[10]] || 'Other' });
  }
  if (!ended && !out.size) throw new Error('The radio said nothing.');
  return [...out.values()].sort((a, b) => (b.rssi ?? -999) - (a.rssi ?? -999));
}
