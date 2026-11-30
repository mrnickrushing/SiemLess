import { Platform } from 'react-native';
import Constants from 'expo-constants';
import * as Notifications from 'expo-notifications';
import { call, get, NotFound } from './api';

export type Prefs = { min_severity: 'low' | 'medium' | 'high' | 'critical'; approvals: boolean; show_details: boolean };
export type PushState = { supported: boolean; enabled: boolean; provider?: 'expo' | 'apns' | null; device: Prefs | null };
export const DEFAULTS: Prefs = { min_severity: 'critical', approvals: true, show_details: false };

Notifications.setNotificationHandler({
  handleNotification: async () => ({ shouldPlaySound: true, shouldSetBadge: false, shouldShowBanner: true, shouldShowList: true }),
});

export async function pushState(): Promise<PushState> {
  try { return { supported: true, ...(await get('/push')) }; } catch (e) {
    if (e instanceof NotFound) return { supported: false, enabled: false, device: null }; // a server from before push
    throw e;
  }
}

export async function permission(): Promise<'granted' | 'denied' | 'ask'> {
  const p = await Notifications.getPermissionsAsync();
  return p.granted ? 'granted' : p.canAskAgain && p.status !== 'denied' ? 'ask' : 'denied';
}

export async function requestPermission(): Promise<boolean> {
  return (await Notifications.requestPermissionsAsync({ ios: { allowAlert: true, allowSound: true, allowBadge: false } })).granted;
}

/** Which token the server needs depends on how it sends; servers from before Expo support send straight to Apple. */
async function deviceToken(provider: PushState['provider']): Promise<string> {
  const t: Promise<{ data: unknown }> = provider === 'expo'
    ? Notifications.getExpoPushTokenAsync({ projectId: Constants.expoConfig?.extra?.eas?.projectId })
    : Notifications.getDevicePushTokenAsync();
  const late = new Promise<never>((_, no) => setTimeout(() => no(new Error('The notification service did not answer. Check your connection and try again.')), 20000));
  return String((await Promise.race([t, late])).data);
}

export async function saveDevice(prefs: Prefs, provider: PushState['provider']): Promise<PushState> {
  const token = await deviceToken(provider);
  return { supported: true, ...(await call('PUT', '/push/device', { ...prefs, token, sandbox: __DEV__ })) };
}

/** Apple may hand the app a new token at any launch; pass it on if this device is registered. */
export async function refreshDevice(): Promise<void> {
  if (Platform.OS !== 'ios') return;
  try {
    if ((await permission()) !== 'granted') return;
    const s = await pushState();
    if (s.enabled && s.device) await saveDevice(s.device, s.provider);
  } catch { /* the next launch tries again */ }
}

export type Target = { type: 'alert' | 'action'; id: string };
function target(n?: Notifications.NotificationResponse | null): Target | null {
  // On iOS a remote notification's own keys are in the trigger payload.
  const c: any = n?.notification.request, d = c?.content?.data?.type ? c.content.data : c?.trigger?.payload;
  return d && (d.type === 'alert' || d.type === 'action') && typeof d.id === 'string' ? { type: d.type, id: d.id } : null;
}

/** Calls back with what the tapped notification is about, including the one that launched the app. */
export function onOpened(fn: (t: Target) => void): () => void {
  if (Platform.OS !== 'ios') return () => undefined;
  const handle = (r?: Notifications.NotificationResponse | null) => {
    const t = target(r);
    if (r) Notifications.clearLastNotificationResponse();
    if (t) fn(t);
  };
  handle(Notifications.getLastNotificationResponse());
  const sub = Notifications.addNotificationResponseReceivedListener(handle);
  return () => sub.remove();
}

/** Nothing about this account stays in Notification Center after signing out. */
export const clearNotifications = () => { if (Platform.OS === 'ios') void Notifications.dismissAllNotificationsAsync().catch(() => undefined); };
