import * as SecureStore from 'expo-secure-store';

export type Session = { api_url: string; username: string; access_token?: string; refresh_token?: string; demo?: boolean };

/** The session is gone for good (revoked, expired, account removed): the user has to sign in again. */
export class SessionExpired extends Error {}
/** The password was right (or the username is ambiguous): the server wants one more field. */
export class NeedsMore extends Error {
  constructor(message: string, public field: 'otp' | 'organization') { super(message); }
}

export const DEMO_URL = process.env.EXPO_PUBLIC_SIEMLESS_DEMO_URL || 'https://siemless-production-d0e920dd.up.railway.app';
export const DEFAULT_URL = process.env.EXPO_PUBLIC_SIEMLESS_API_URL || '';
const KEY = 'tokens';
const SERVER_KEY = 'server';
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

/** Something answered, but not with data: not a SiemLess server, or one from before this address existed. */
export class NotData extends Error {}

async function json(r: Response): Promise<any> {
  try { return await r.json(); } catch { throw new NotData('This address did not answer like a SiemLess server.'); }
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

/** The server used last, to prefill the sign-in form. */
export async function lastServer(): Promise<string> {
  try { return ((await SecureStore.getItemAsync(SERVER_KEY)) || DEFAULT_URL).replace(/^https:\/\//, ''); } catch { return DEFAULT_URL; }
}

async function open(api_url: string, data: any): Promise<Session> {
  if (!data?.access_token || !data?.refresh_token) throw new Error('This address did not answer like a SiemLess server.');
  await save({ api_url, username: data.username, access_token: data.access_token, refresh_token: data.refresh_token });
  await SecureStore.setItemAsync(SERVER_KEY, api_url, STORE).catch(() => undefined);
  return session!;
}

const SERVER_TROUBLE = 'The server had a problem. Try again shortly.';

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
  if (r.status === 404 || r.status === 405) throw new Error('This server does not support the mobile app yet. Ask its administrator to update it.');
  const data = await json(r);
  if (!r.ok) {
    const message = reason(data, r.status >= 500 ? SERVER_TROUBLE : 'Sign in failed.');
    if (r.headers.get('x-mfa-required')) throw new NeedsMore(body.otp ? message : 'Enter the code from your authenticator app, or a recovery code.', 'otp');
    if (r.status === 401 && /organization/i.test(message)) throw new NeedsMore(message, 'organization');
    throw new Error(r.status === 401 ? 'That username or password is not correct.' : message);
  }
  return open(api_url, data);
}

/** Create an account with an invite code from the server's administrator; signs in straight away. */
export async function register(server: string, body: { code: string; username: string; password: string }): Promise<Session> {
  const api_url = normalizeServer(server);
  const r = await post(api_url + '/api/v1/auth/register', { ...body, device_name: 'SiemLess iOS' });
  if (r.status === 404 || r.status === 405) throw new Error('This server does not offer registration. Ask its administrator for an account.');
  const data = await json(r);
  if (!r.ok) throw new Error(reason(data, r.status >= 500 ? SERVER_TROUBLE : 'The account could not be created.'));
  return open(api_url, data);
}

/** Permanently delete the signed-in account on its server. */
export async function deleteAccount(password: string): Promise<void> {
  const attempt = () => send(session!.api_url + '/api/v1/auth/account/delete', {
    method: 'POST', credentials: 'omit', body: JSON.stringify({ password }),
    headers: { 'Content-Type': 'application/json', Accept: 'application/json', Authorization: 'Bearer ' + session!.access_token },
  });
  if (!session || session.demo) throw new Error('The demo has no account to delete.');
  await get('/auth/me'); // renews an expired token first
  const r = await attempt();
  if (r.status === 404 || r.status === 405) throw new Error('This server cannot delete accounts from the app. Ask its administrator.');
  const data = await json(r);
  if (!r.ok) throw new Error(reason(data, r.status >= 500 ? SERVER_TROUBLE : 'The account could not be deleted.'));
  await unpairAll(session!).catch(() => undefined);
  await clear();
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
  if (!old.demo) await unpairAll(old).catch(() => undefined);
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

export class NotFound extends Error {}

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

/** Call an API path. Refresh tokens work once, so concurrent 401s share a single refresh. */
export async function call(method: Method, path: string, body?: unknown): Promise<any> {
  for (let attempt = 0; ; attempt++) {
    const used = session;
    if (!used) throw new SessionExpired('Sign in to continue.');
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (used.access_token) headers.Authorization = 'Bearer ' + used.access_token;
    let r: Response;
    try {
      r = await send(used.api_url + '/api/v1' + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: used.demo ? 'include' : 'omit' });
    } catch (e: any) {
      // A change can reach the server even though its answer never came back.
      throw method === 'GET' ? e : new Error(e.message + ' Your change may have been saved: refresh before trying again.');
    }
    if (r.status === 401 && attempt === 0) {
      if (session === used) {
        refreshing ??= renew(used).finally(() => { refreshing = null; });
      }
      if (refreshing) await refreshing;
      continue;
    }
    if (r.status === 401) { await clear(); throw new SessionExpired('Your session ended. Sign in again.'); }
    if (r.status === 204) return null;
    if (r.ok) return json(r);
    const data = await r.json().catch(() => null);
    if (r.status === 403) throw new Error(used.demo ? 'The demo is read-only.' : reason(data, 'Your account does not have access to this.'));
    if (r.status === 404) throw new NotFound(reason(data, 'This no longer exists on the server.'));
    const detail = typeof data?.detail?.error === 'string' ? data.detail.error : reason(data, '');
    if (/^Parse error/.test(detail)) throw new Error('That search is incomplete or not valid.');
    throw new Error(detail && r.status !== 500 ? detail : r.status >= 500 ? SERVER_TROUBLE : 'The request failed (' + r.status + ').');
  }
}

// ---------------------------------------------------------------------------
// Pairings: what this phone needs to approve things on computers. They stay here and are never sent anywhere.

/** `host` is what the user called it when pairing: a server that mixes names up cannot change what is being approved. */
export type Pairing = { id: string; host: string; approver: string; secret: string };
const PAIRS_KEY = 'pairings', MAX_PAIRS = 12; // the Keychain is meant for small values
let pairing: Promise<unknown> = Promise.resolve();

async function stored(): Promise<(Pairing & { owner: string })[]> {
  const raw = await SecureStore.getItemAsync(PAIRS_KEY);
  const v = raw ? JSON.parse(raw) : [];
  return Array.isArray(v) ? v : [];
}
const owner = () => { if (!session || session.demo) throw new Error('Sign in first.'); return session.api_url + ' ' + session.username; };

/** Those of the account that is signed in. */
export async function pairings(): Promise<Pairing[]> {
  if (!session || session.demo) return [];
  const me = owner();
  return (await stored()).filter((p) => p.owner === me);
}

/** Pairs with a computer, or forgets it. */
export function pair(p: Pairing | { id: string; secret: null }): Promise<void> {
  const next = pairing.catch(() => undefined).then(async () => {
    const me = owner(), rest = (await stored()).filter((x) => x.owner !== me || x.id !== p.id);
    if (p.secret !== null) {
      if (rest.length >= MAX_PAIRS) throw new Error(`A phone can be paired with ${MAX_PAIRS} computers. Remove one first.`);
      rest.push({ ...(p as Pairing), owner: me });
    }
    await SecureStore.setItemAsync(PAIRS_KEY, JSON.stringify(rest), STORE);
  });
  pairing = next;
  return next;
}

/** Signing out takes this account's pairings along. */
async function unpairAll(of: Session): Promise<void> {
  const rest = (await stored().catch(() => [])).filter((p) => p.owner !== of.api_url + ' ' + of.username);
  if (rest.length) await SecureStore.setItemAsync(PAIRS_KEY, JSON.stringify(rest), STORE); else await SecureStore.deleteItemAsync(PAIRS_KEY);
}

export const get = (path: string) => call('GET', path);

// ---------------------------------------------------------------------------
// Wi-Fi networks the person saved for scanning. They stay on this phone too.

export type Saved = { ssid: string; password: string };
const WIFI_KEY = 'wifi', MAX_WIFI = 15;
export async function savedWifi(): Promise<Saved[]> {
  try { const v = JSON.parse((await SecureStore.getItemAsync(WIFI_KEY)) || '[]'); return Array.isArray(v) ? v : []; } catch { return []; }
}
export async function saveWifi(ssid: string, password: string | null): Promise<Saved[]> {
  const rest = (await savedWifi()).filter((w) => w.ssid !== ssid);
  if (password !== null) { if (rest.length >= MAX_WIFI) throw new Error(`This phone keeps ${MAX_WIFI} networks. Remove one first.`); rest.push({ ssid, password }); }
  await SecureStore.setItemAsync(WIFI_KEY, JSON.stringify(rest), STORE);
  return rest;
}
