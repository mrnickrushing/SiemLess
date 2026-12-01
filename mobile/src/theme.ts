import { Platform, TextStyle } from 'react-native';

/** Neon on near-black. Every text color is at least 4.5:1 on `bg` and `panel`. */
export const C = { bg: '#05060F', panel: '#0B1020', line: '#21406B', cyan: '#00F0FF', pink: '#FF4FB4', yellow: '#FCEE0A', white: '#EAF6FF', muted: '#8FA6C9', red: '#FF5C7A', amber: '#FFB020', green: '#3DFF9A' };
export const MONO = Platform.select({ ios: 'Menlo', default: 'monospace' });
export const glow = (color: string, radius = 12): TextStyle => ({ textShadowColor: color + '99', textShadowRadius: radius, textShadowOffset: { width: 0, height: 0 } });

export function severityColor(value: string): string {
  if (['critical', 'error', 'failed', 'down', 'true_positive', 'malicious', 'not_allowed', 'problem', 'refused'].includes(value)) return C.red;
  if (value === 'high') return C.pink;
  if (['medium', 'stale', 'never_polled', 'pending_approval', 'investigating', 'needs_review', 'draft', 'new', 'suspicious', 'misconfiguration'].includes(value)) return C.amber;
  if (['healthy', 'resolved', 'closed', 'completed', 'contained', 'executed', 'approved', 'accepted', 'benign', 'online', 'allowed', 'running', 'done', 'paired'].includes(value)) return C.green;
  if (['rejected', 'expired', 'discarded', 'offline', 'false_positive', 'unknown', 'undecided', 'stopped', 'not_paired'].includes(value)) return C.muted;
  return C.cyan;
}

export function ago(iso?: string): string {
  if (!iso) return '';
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return Math.floor(s / 60) + ' min ago';
  if (s < 86400) return Math.floor(s / 3600) + ' h ago';
  if (s < 7 * 86400) return Math.floor(s / 86400) + ' d ago';
  return new Date(iso).toLocaleDateString();
}

export const words = (v?: string | null) => { const t = String(v || '').replace(/_/g, ' '); return t.charAt(0).toUpperCase() + t.slice(1); };
export const when = (v?: string | null) => (v ? new Date(v).toLocaleString() : '');
export const list = (v: any) => (Array.isArray(v) ? v.map(String).join(', ') : '');
