import client from './client';

export type HuntValue = string | number | boolean | null | HuntValue[] | { [k: string]: HuntValue };

export interface HuntChart {
  type: 'bar' | 'timechart';
  x: string | null;
  y?: string[];
  series?: string[];
  span_seconds?: number;
}

export interface HuntResult {
  query: string;
  columns: string[];
  rows: Record<string, HuntValue>[];
  chart: HuntChart | null;
  stats: {
    scanned: number | null;
    returned: number;
    truncated: boolean;
    compiled: 'sql' | 'hybrid';
    pushed_down: string[];
    elapsed_ms: number;
    earliest: string | null;
    latest: string | null;
  };
}

export interface HuntError {
  error: string;
  position: number;
  token: string;
}

/** Index of the first `|` outside quotes, or -1. */
function firstPipe(q: string): number {
  let quote: string | null = null;
  for (let i = 0; i < q.length; i++) {
    const ch = q[i];
    if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '|') {
      return i;
    }
  }
  return -1;
}

/** True when the query uses the pipe language (a `|` outside quotes). */
export function isPipeQuery(q: string): boolean {
  return firstPipe(q) !== -1;
}

/** Fields the search filter (before the first `|`) understands. */
export const FILTER_FIELDS = [
  'source_ip', 'destination_ip', 'hostname', 'user', 'severity', 'category', 'log_type', 'log_source',
  'process', 'action', 'country',
];

/** Drill down from a result cell: add it to the filter, or as a where-clause for other fields. */
export function pivotQuery(q: string, field: string, value: string): string {
  const quoted = `"${value.replace(/"/g, '')}"`;
  if (FILTER_FIELDS.includes(field)) {
    const idx = firstPipe(q);
    const filter = (idx === -1 ? q : q.slice(0, idx)).trim();
    const base = filter === '*' ? '' : filter;
    return `${base ? `${base} ` : ''}${field}:${quoted}`.trim();
  }
  const idx = firstPipe(q);
  const filter = (idx === -1 ? q : q.slice(0, idx)).trim() || '*';
  return `${filter} | where ${field} = ${quoted}`;
}

export async function runHunt(q: string, maxRows = 1000, backend?: string): Promise<HuntResult> {
  const response = await client.post<HuntResult>('/search/query', { q, max_rows: maxRows, backend: backend || undefined });
  return response.data;
}

export interface QueryBackends {
  default: string;
  backends: string[];
}

export async function getQueryBackends(): Promise<QueryBackends> {
  return (await client.get<QueryBackends>('/search/backends')).data;
}

export function huntErrorDetail(err: unknown): HuntError | null {
  const detail = (err as { detail?: unknown })?.detail;
  if (detail && typeof detail === 'object' && 'error' in (detail as object)) {
    return detail as HuntError;
  }
  return null;
}
