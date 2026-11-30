import { useEffect, useState } from 'react';
import { AppState, Platform } from 'react-native';
import * as SecureStore from 'expo-secure-store';
import * as Updates from 'expo-updates';
import { C } from './theme';

/** Over-the-air updates: new JavaScript for the installed build, from Expo's update service. */
const KEY = 'siemless.updates.auto', EVERY = 30 * 60 * 1000;
let auto: boolean | null = null, last = 0;

export async function autoUpdates(): Promise<boolean> {
  if (auto === null) { try { auto = (await SecureStore.getItemAsync(KEY)) !== 'off'; } catch { return false; } } // unknown: do not contact anyone
  return auto;
}
export async function setAutoUpdates(on: boolean): Promise<void> {
  await SecureStore.setItemAsync(KEY, on ? 'on' : 'off', { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY });
  auto = on;
  if (on) { last = 0; void autoCheck(); }
}

async function autoCheck(): Promise<void> {
  if (!Updates.isEnabled || !(await autoUpdates()) || Date.now() - last < EVERY) return;
  last = Date.now();
  try {
    const r = await Updates.checkForUpdateAsync();
    if (r.isAvailable || r.isRollBackToEmbedded) await Updates.fetchUpdateAsync(); // applies at the next start
  } catch { /* the next time the app opens tries again */ }
}

/** Looks for updates when the app opens or comes back, at most every 30 minutes, unless the user turned that off. */
export function useAutoUpdates(): void {
  useEffect(() => {
    if (Platform.OS !== 'ios') return;
    void autoCheck();
    const sub = AppState.addEventListener('change', (s) => { if (s === 'active') void autoCheck(); });
    return () => sub.remove();
  }, []);
}

const REACH = 'Could not reach the update service. Check your connection and try again.';
const offline = <T,>(p: Promise<T>): Promise<T> => p.catch(() => { throw new Error(REACH); });
export const checkForUpdate = () => { last = Date.now(); return offline(Updates.checkForUpdateAsync()); };
export const downloadUpdate = () => offline(Updates.fetchUpdateAsync());
export const restartApp = () => Updates.reloadAsync({ reloadScreenOptions: { backgroundColor: C.bg, spinner: { enabled: true, color: C.cyan, size: 'large' } } });

const notesOf = (manifest: any): string[] => {
  const n = manifest?.extra?.expoClient?.extra?.updateNotes;
  return Array.isArray(n) ? n.filter((x) => typeof x === 'string' && x).slice(0, 12) : [];
};

export type Ota = {
  enabled: boolean; builtIn: boolean; recovered: boolean; id: string; published?: Date; channel: string; runtime: string; notes: string[];
  checking: boolean; downloading: boolean; progress?: number; checked?: Date;
  /** An update waiting to be downloaded, or downloaded and waiting for a restart. `withdrawn` goes back to the built-in version. */
  next: null | { ready: boolean; withdrawn: boolean; published?: Date; notes: string[] };
};
export function useOta(): Ota {
  const u = Updates.useUpdates(), now = u.currentlyRunning;
  const found = u.isUpdatePending ? u.downloadedUpdate : u.isUpdateAvailable ? u.availableUpdate : undefined;
  return {
    enabled: Updates.isEnabled, builtIn: now.isEmbeddedLaunch, recovered: now.isEmergencyLaunch, id: now.updateId || '', published: now.createdAt,
    channel: now.channel || '', runtime: now.runtimeVersion || '', notes: now.isEmbeddedLaunch ? [] : notesOf(now.manifest),
    checking: u.isChecking, downloading: u.isDownloading, progress: u.downloadProgress, checked: u.lastCheckForUpdateTimeSinceRestart,
    next: u.isUpdatePending || u.isUpdateAvailable
      ? { ready: u.isUpdatePending, withdrawn: found?.type === Updates.UpdateInfoType.ROLLBACK, published: found?.type === Updates.UpdateInfoType.NEW ? found.createdAt : undefined, notes: notesOf(found?.manifest) }
      : null,
  };
}

export function useAutoSetting(): [boolean | null, (on: boolean) => Promise<void>] {
  const [on, set] = useState<boolean | null>(null);
  useEffect(() => { void autoUpdates().then(set); }, []);
  return [on, async (v) => { await setAutoUpdates(v); set(v); }];
}
