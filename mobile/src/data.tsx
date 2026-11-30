import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { call, get, NotFound, Session, SessionExpired } from './api';

/** Who is signed in. `canWrite` only decides what to show: the server enforces it. */
export type Me = { session: Session; role: string | null | undefined; canWrite: boolean; ended: (message: string, start?: 'welcome') => void; openAccount: () => void };
export const MeContext = createContext<Me>(null as unknown as Me);
export const useMe = () => useContext(MeContext);

type Change = { id: string; patch: any } | 'reload';
const listeners = new Set<(c: Change) => void>();
/** Tell every list on screen that a record changed, so going back never shows stale rows. */
export const changed = (c: Change) => listeners.forEach((l) => l(c));
function useChanges(fn: (c: Change) => void) {
  const latest = useRef(fn); latest.current = fn;
  useEffect(() => { const l = (c: Change) => latest.current(c); listeners.add(l); return () => { listeners.delete(l); }; }, []);
}

export function useLoad<T = any>(path: string | null, loader: (path: string) => Promise<T> = get) {
  const { ended } = useMe();
  const [data, setData] = useState<T | null>(null), [error, setError] = useState(''), [busy, setBusy] = useState(false);
  const seq = useRef(0), fn = useRef(loader); fn.current = loader;
  const load = useCallback(async () => {
    if (!path) return;
    const id = ++seq.current;
    setBusy(true); setError('');
    try { const d = await fn.current(path); if (id === seq.current) setData(d); } catch (e: any) {
      if (e instanceof SessionExpired) ended(e.message); else if (id === seq.current) setError(e?.message || 'Could not load this.');
    } finally { if (id === seq.current) setBusy(false); }
  }, [path, ended]);
  useEffect(() => { setData(null); void load(); return () => { seq.current++; }; }, [load]);
  return { data, setData, error, busy, reload: load };
}

/** Endless list. `path` has no paging parameters; a server answering with a plain array is a single page. */
export function usePaged(path: string, size = 30) {
  const { ended } = useMe();
  const [rows, setRows] = useState<any[] | null>(null), [total, setTotal] = useState(0), [busy, setBusy] = useState(false), [error, setError] = useState('');
  const state = useRef({ seq: 0, page: 0, done: false, loading: false });
  const fetchPage = useCallback(async (page: number) => {
    const s = state.current;
    if (page > 1 && (s.loading || s.done)) return;
    const id = ++s.seq;
    s.loading = true; setBusy(true); setError('');
    try {
      const d = await get(path + (path.includes('?') ? '&' : '?') + 'page=' + page + '&page_size=' + size);
      if (id !== s.seq) return;
      const items: any[] = Array.isArray(d) ? d : d?.items || [];
      s.page = page; s.done = Array.isArray(d) || items.length < size;
      setTotal(Array.isArray(d) ? items.length : d?.total ?? items.length);
      // Rows shift between pages as new ones arrive, so the same row can come back.
      setRows((old) => { if (page === 1 || !old) return items; const seen = new Set(old.map((r) => r.id)); return old.concat(items.filter((r) => !seen.has(r.id))); });
    } catch (e: any) {
      if (e instanceof SessionExpired) ended(e.message); else if (id === s.seq) setError(e?.message || 'Could not load this.');
    } finally { if (id === s.seq) { s.loading = false; setBusy(false); } }
  }, [path, size, ended]);
  useEffect(() => {
    state.current = { ...state.current, seq: state.current.seq + 1, page: 0, done: false, loading: false };
    setRows(null); void fetchPage(1);
    return () => { state.current.seq++; };
  }, [fetchPage]);
  useChanges((c) => { if (c === 'reload') void fetchPage(1); else setRows((old) => old && old.map((r) => (r.id === c.id ? { ...r, ...c.patch } : r))); });
  return { rows, total, busy, error, reload: () => fetchPage(1), more: () => { if (state.current.page) void fetchPage(state.current.page + 1); } };
}

/** Runs one change at a time and reports what went wrong. */
export function useAction() {
  const { ended } = useMe();
  const [busy, setBusy] = useState(''), [error, setError] = useState('');
  const lock = useRef(false), alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  const run = useCallback(async (name: string, fn: () => Promise<any>): Promise<boolean> => {
    if (lock.current) return false;
    lock.current = true; setBusy(name); setError('');
    try { await fn(); return true; } catch (e: any) {
      if (e instanceof SessionExpired) ended(e.message); else if (alive.current) setError(e?.message || 'That did not work.');
      return false;
    } finally { lock.current = false; if (alive.current) setBusy(''); }
  }, [ended]);
  return { busy, error, setError, run };
}

/** A record a list points at, or null if it has been deleted. */
export const NotFoundSafe = (path: string) => get(path).catch((e) => { if (e instanceof NotFound) return null; throw e; });
export { call, get };
export const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
