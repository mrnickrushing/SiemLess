import type { Fact } from '../modules/lan-scan';

export type Near = { ssid: string; bssid: string; rssi: number | null; channel: number | null };
const MAC = /\b([0-9a-f]{1,2}(?::[0-9a-f]{1,2}){5})\b/i;

/** Reads what AirPort Utility's Wi-Fi scanner copies: one network per line (name, BSSID, signal, channel, time), in any order after the name. */
export function parseNear(text: string): Near[] {
  const best = new Map<string, Near>();
  for (const line of text.slice(0, 200000).split(/\r?\n/).slice(0, 2000)) {
    const m = MAC.exec(line);
    if (!m) continue;
    const bssid = m[1].toLowerCase().split(':').map((x) => x.padStart(2, '0')).join(':'), rest = line.slice(m.index + m[0].length).split(/[,;\t"']+|\s+/);
    const ssid = line.slice(0, m.index).replace(/(BSSID|SSID)\s*[:=]\s*/gi, '').replace(/^[\s,;"'\t]+|[\s,;"'\t(]+$/g, '').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').slice(0, 64);
    const rssi = rest.map((x) => /^-(\d{1,3})(dBm)?$/i.exec(x)).find(Boolean), channel = rest.map((x) => /^(\d{1,3})$/.exec(x)).find(Boolean);
    const n: Near = { ssid, bssid, rssi: rssi && +rssi[1] <= 120 ? -rssi[1] : null, channel: channel && +channel[1] >= 1 && +channel[1] <= 233 ? +channel[1] : null };
    const old = best.get(bssid);
    if (!old || (n.rssi ?? -999) > (old.rssi ?? -999)) best.set(bssid, n);
  }
  return [...best.values()].sort((a, b) => (b.rssi ?? -999) - (a.rssi ?? -999)).slice(0, 300);
}

const pick = (facts: Fact[], label: string, ok: (v: string) => boolean = () => true) => facts.find((f) => f.label === label && ok(f.value))?.value;
/** The few things a list shows. A device can claim anything, so all of it is "says it is". */
export function sum(facts: Fact[]) {
  const name = pick(facts, 'Name', (v) => !/^(hue|printer)$/i.test(v)) || pick(facts, 'Host') || pick(facts, 'Full name');
  const maker = pick(facts, 'Maker'), model = pick(facts, 'Model') || pick(facts, 'Product'), mac = pick(facts, 'MAC', (v) => MAC.test(v));
  const what = model && maker && model.toLowerCase().startsWith(maker.toLowerCase()) ? model : [maker, model].filter(Boolean).join(' ');
  return { name: name?.replace(/\.local$/, ''), what: what || undefined, system: pick(facts, 'System'), mac: mac?.toLowerCase() };
}
export const byAddress = (a: { ip: string }, b: { ip: string }) => { const n = (s: string) => s.split('.').reduce((t, x) => t * 256 + +x, 0); return n(a.ip) - n(b.ip); };
/** Sections in the order they came, each with its facts. */
export function grouped(facts: Fact[]): [string, Fact[]][] {
  const out = new Map<string, Fact[]>();
  for (const f of facts) out.set(f.section, [...(out.get(f.section) || []), f]);
  return [...out];
}
export function report(wifi: { ssid: string | null; cidr: string }, at: string, hosts: { ip: string; ms: number; ports?: number[]; facts?: Fact[] }[]): string {
  return [`${wifi.ssid || 'Wi-Fi'} ${wifi.cidr}, scanned ${at}`, ...hosts.map((h) => ['', h.ip + (h.ports ? ', open ports: ' + (h.ports.join(', ') || 'none') : ', not inspected'), ...(h.facts || []).map((f) => `  ${f.section} | ${f.label}: ${f.value}`)].join('\n'))].join('\n');
}
