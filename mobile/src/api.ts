import * as SecureStore from 'expo-secure-store';

export type Session = { api_url: string; username: string; access_token?: string; refresh_token?: string; demo?: boolean };

/** The session is gone for good (revoked, expired, account removed): the user has to sign in again. */
export class SessionExpired extends Error {}

export const DEMO_URL = process.env.EXPO_PUBLIC_SIEMLESS_DEMO_URL || 'https://siemless-production-d0e920dd.up.railway.app';
export const DEFAULT_URL = process.env.EXPO_PUBLIC_SIEMLESS_API_URL || '';
const KEY = 'tokens';
const STORE = { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY };
const TIMEOUT_MS = 20000;

let session: Session | null = null;
let refreshing: Promise<void> | null = null;

/** "siem.example.com/" -> "https://siem.example.com". Credentials are never sent over plain HTTP. */
export function normalizeServer(input: string): string {
  const raw = input.trim().replace(/\/+$/, '');
  if (!raw) throw new Error('Enter your SiemLess server address.');
  if (/^http:\/\//i.test(raw)) throw new Error('Use an https:// address. SiemLess does not sign in over an unencrypted connection.');
  const url = /^https:\/\//i.test(raw) ? raw : 'https://' + raw;
  if (!/^https:\/\/[^\s/?#@]+(:\d+)?(\/[^\s?#]*)?$/i.test(url)) throw new Error('That server address is not valid.');
  return url;
}

async function send(url: string, init: RequestInit = {}): Promise<Response> {
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), TIMEOUT_MS);
  try {
    return await fetch(url, { ...init, signal: abort.signal });
  } catch {
    throw new Error(abort.signal.aborted ? 'The server took too long to answer.' : 'Could not reach the server. Check the address and your connection.');
  } finally {
    clearTimeout(timer);
  }
}

const post = (url: string, body?: unknown) =>
  send(url, { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify(body ?? {}) });

async function json(r: Response): Promise<any> {
  try { return await r.json(); } catch { throw new Error('This address did not answer like a SiemLess server.'); }
}

function reason(body: any, fallback: string): string {
  return typeof body?.detail === 'string' ? body.detail : fallback;
}

async function save(next: Session) {
  session = next;
  await SecureStore.setItemAsync(KEY, JSON.stringify(next), STORE);
}

async function clear() {
  session = null;
  await SecureStore.deleteItemAsync(KEY);
}

/** The signed-in session from the Keychain, if there is one. */
export async function restore(): Promise<Session | null> {
  try {
    const raw = await SecureStore.getItemAsync(KEY);
    const stored = raw ? JSON.parse(raw) : null;
    session = stored?.api_url && (stored.demo || stored.refresh_token) ? stored : null;
  } catch {
    session = null;
  }
  return session;
}

export async function signIn(server: string, body: { username: string; password: string; otp?: string; organization?: string }): Promise<Session> {
  const api_url = normalizeServer(server);
  const r = await post(api_url + '/api/v1/auth/mobile/login', { ...body, device_name: 'SiemLess iOS' });
  const data = await json(r);
  if (!r.ok) throw new Error(reason(data, r.status >= 500 ? 'The server had a problem. Try again shortly.' : 'Sign in failed.'));
  if (!data.access_token || !data.refresh_token) throw new Error('This address did not answer like a SiemLess server.');
  await save({ api_url, username: data.username, access_token: data.access_token, refresh_token: data.refresh_token });
  return session!;
}

/** Read-only public demo. The server hands out a short cookie session; there are no credentials to keep. */
export async function startDemo(): Promise<Session> {
  const r = await post(DEMO_URL + '/api/v1/auth/demo-login');
  const data = await json(r);
  if (!r.ok) throw new Error(reason(data, 'The demo is not available right now.'));
  await save({ api_url: DEMO_URL, username: data.username, demo: true });
  return session!;
}

export async function signOut(): Promise<void> {
  const old = session;
  await clear();
  if (!old) return;
  const path = old.demo ? '/api/v1/auth/logout' : '/api/v1/auth/mobile/logout';
  await post(old.api_url + path, old.demo ? {} : { refresh_token: old.refresh_token }).catch(() => undefined);
}

async function renew(from: Session): Promise<void> {
  if (from.demo) { await startDemo(); return; }
  const r = await post(from.api_url + '/api/v1/auth/mobile/refresh', { refresh_token: from.refresh_token });
  if (r.status === 401 || r.status === 403) { await clear(); throw new SessionExpired('Your session ended. Sign in again.'); }
  if (!r.ok) throw new Error('Could not renew your session. Try again.');
  const data = await json(r);
  if (session !== from) return; // signed out meanwhile
  await save({ ...from, access_token: data.access_token, refresh_token: data.refresh_token });
}

/** GET an API path. Refresh tokens work once, so concurrent 401s share a single refresh. */
export async function get(path: string): Promise<any> {
  for (let attempt = 0; ; attempt++) {
    const used = session;
    if (!used) throw new SessionExpired('Sign in to continue.');
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (used.access_token) headers.Authorization = 'Bearer ' + used.access_token;
    const r = await send(used.api_url + '/api/v1' + path, { headers, credentials: used.demo ? 'include' : 'omit' });
    if (r.status === 401 && attempt === 0) {
      if (session === used) {
        refreshing ??= renew(used).finally(() => { refreshing = null; });
      }
      if (refreshing) await refreshing;
      continue;
    }
    if (r.status === 401) { await clear(); throw new SessionExpired('Your session ended. Sign in again.'); }
    if (r.status === 403) throw new Error('Your account does not have access to this.');
    if (!r.ok) throw new Error(r.status >= 500 ? 'The server had a problem. Try again shortly.' : 'The request failed (' + r.status + ').');
    return json(r);
  }
}
