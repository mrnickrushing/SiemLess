import { Linking } from 'react-native';
import * as Application from 'expo-application';
import { get, NotData, NotFound } from './api';

/** Builds of the app itself, from TestFlight or the App Store. The app asks its own server which ones exist. */
export type Release = { version: string; build: number; date: string; notes: string[] };
export type Releases = { supported: boolean; store: 'testflight' | 'appstore'; list: Release[] };
export const installed = { version: Application.nativeApplicationVersion || '', build: Number(Application.nativeBuildVersion) || 0 };

export async function loadReleases(path: string): Promise<Releases> {
  try {
    const d = await get(path);
    const list = (Array.isArray(d?.releases) ? d.releases : []).filter((r: any) => Number.isInteger(r?.build) && typeof r.version === 'string');
    return { supported: true, store: d?.channel === 'appstore' ? 'appstore' : 'testflight', list: list.map((r: any) => ({ ...r, date: String(r.date || ''), notes: Array.isArray(r.notes) ? r.notes.map(String) : [] })).sort((a: Release, b: Release) => b.build - a.build) };
  } catch (e) {
    // A server from before this list: it answers with a 404, or with its web page.
    if (e instanceof NotFound || e instanceof NotData) return { supported: false, store: 'testflight', list: [] };
    throw e;
  }
}
export const RELEASES = '/app/releases';
export const newerBuild = (r: Releases | null): Release | null => (r && installed.build && r.list[0] && r.list[0].build > installed.build ? r.list[0] : null);

const day = (iso: string) => { const [y, m, d] = iso.split('-').map(Number); return y && m && d ? new Date(y, m - 1, d) : null; };
export const dayText = (iso: string) => day(iso)?.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) || '';
/** TestFlight builds stop opening 90 days after they are uploaded. */
export function expiry(r: Releases | null): Date | null {
  const mine = r && r.store === 'testflight' ? r.list.find((x) => x.build === installed.build) : null, d = mine && day(mine.date);
  return d ? new Date(d.getFullYear(), d.getMonth(), d.getDate() + 90) : null;
}

// The addresses are fixed here: a server only says which store, never where to go.
const APP = '6840889476';
export async function openStore(store: Releases['store']): Promise<void> {
  const [first, web] = store === 'appstore' ? [`itms-apps://apps.apple.com/app/id${APP}`, `https://apps.apple.com/app/id${APP}`] : [`itms-beta://beta.itunes.apple.com/v1/app/${APP}`, 'https://testflight.apple.com'];
  try { await Linking.openURL(first); } catch { await Linking.openURL(web); }
}
