import type { MapLink } from '../../api/network';

export const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '');
export const message = (e: unknown): string => {
  const detail = (e as { response?: { data?: { detail?: unknown } } } | null)?.response?.data?.detail;
  return typeof detail === 'string' ? detail : (e as Error | null)?.message || '';
};
export const KINDS: Record<string, string> = { printer: 'Printer', camera: 'Camera', server: 'Server', storage: 'Storage', windows: 'Windows computer', router: 'Router', switch: 'Switch' };
export function bits(n: number | null | undefined): string {
  if (n == null) return '';
  for (const [size, unit] of [[1e9, 'Gb/s'], [1e6, 'Mb/s'], [1e3, 'kb/s']] as const) if (n >= size) return `${n / size >= 100 ? Math.round(n / size) : Number((n / size).toFixed(1))} ${unit}`;
  return `${Math.round(n)} b/s`;
}
export const bytes = (n: number) => (n >= 2 ** 30 ? `${(n / 2 ** 30).toFixed(1)} GB` : `${Math.round(n / 2 ** 20)} MB`);
export const volume = (n: number) => { for (const [size, unit] of [[1e12, 'TB'], [1e9, 'GB'], [1e6, 'MB'], [1e3, 'kB']] as const) if (n >= size) return `${n / size >= 100 ? Math.round(n / size) : Number((n / size).toFixed(1))} ${unit}`; return `${n} B`; };
export const span = (s: number) => (s >= 172800 ? `${Math.floor(s / 86400)} days` : s >= 7200 ? `${Math.floor(s / 3600)} hours` : `${Math.max(1, Math.round(s / 60))} min`);
export const HOW: Record<MapLink['how'], string> = { reported: 'Reported by the device', seen: 'Alone on this port', shared: 'Somewhere behind this port' };
export const lines = (v: { added: number | null; removed: number | null }) => (v.added === null ? 'First backup' : [v.added && `${v.added} added`, v.removed && `${v.removed} removed`].filter(Boolean).join(', ') || 'Reordered');
