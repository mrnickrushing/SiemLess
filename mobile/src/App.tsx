import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ActivityIndicator, AppState, StatusBar, View } from 'react-native';
import { DarkTheme, NavigationContainer, StackActions } from '@react-navigation/native';
import { createNativeStackNavigator } from '@react-navigation/native-stack';
import { SafeAreaProvider } from 'react-native-safe-area-context';
import { get, restore, Session, SessionExpired, signOut } from './api';
import { Account } from './account';
import { Auth } from './auth';
import { MeContext, UUID } from './data';
import { navRef, Routes } from './nav';
import { useAutoUpdates } from './ota';
import { clearNotifications, onOpened, refreshDevice, Target } from './push';
import { AlertScreen } from './screens/alert';
import { CaseScreen } from './screens/case';
import { ApprovalScreen, AssetScreen, EventScreen, SourceScreen, TriageScreen } from './screens/details';
import { Home } from './screens/home';
import { ApprovalsScreen, AssetsScreen, SourcesScreen, TriageListScreen } from './screens/lists';
import { CvesScreen, MapScreen, PortScreen, PortsScreen } from './screens/health';
import { RemoteComputerScreen, RemoteScreen, RemoteUseScreen } from './screens/remote';
import { CloudAppScreen, CloudAppsScreen, ComputerScreen, ComputersScreen } from './screens/computers';
import { ConfigScreen, ConfigsScreen, TrafficScreen } from './screens/traffic';
import { NearWifiScreen, PhoneDeviceScreen, PhoneScanScreen } from './screens/phone';
import { DeviceScreen, NetworkScreen, NetworkToolsScreen, ProbeScreen } from './screens/network';
import { NotificationsScreen } from './screens/notifications';
import { UpdatesScreen } from './screens/updates';
import { C } from './theme';

const Stack = createNativeStackNavigator<Routes>();
const theme = { ...DarkTheme, colors: { ...DarkTheme.colors, background: C.bg, card: C.bg, text: C.white, border: C.line, primary: C.cyan } };

export default function App() {
  const [session, setSession] = useState<Session | null>(null), [ready, setReady] = useState(false), [exit, setExit] = useState<{ notice?: string; start?: 'welcome' | 'signin' }>({});
  useAutoUpdates();
  useEffect(() => { restore().then(setSession).finally(() => setReady(true)); }, []);
  const enter = useCallback((next: Session) => { setExit({}); setSession(next); }, []);
  const ended = useCallback((notice: string, start: 'welcome' | 'signin' = notice ? 'signin' : 'welcome') => { clearNotifications(); setExit({ notice, start }); setSession(null); }, []);
  // Keyed by account, so nothing from one session can stay on screen for the next.
  return <SafeAreaProvider style={{ backgroundColor: C.bg }}><StatusBar barStyle="light-content" />
    {!ready ? <View style={{ flex: 1, backgroundColor: C.bg, alignItems: 'center', justifyContent: 'center' }}><ActivityIndicator color={C.cyan} /></View>
      : session ? <Main key={session.api_url + session.username} session={session} onEnded={ended} />
        : <Auth onDone={enter} notice={exit.notice || undefined} start={exit.start} />}
  </SafeAreaProvider>;
}

function Main({ session, onEnded }: { session: Session; onEnded: (message: string, start?: 'welcome') => void }) {
  // undefined: not known yet, or a server from before roles were reported. null: no role.
  const [role, setRole] = useState<string | null | undefined>(undefined), [known, setKnown] = useState(false), [account, setAccount] = useState(false);
  const waiting = useRef<Target | null>(null);
  const ended = useCallback((m: string, start?: 'welcome') => { setAccount(false); onEnded(m, start); }, [onEnded]);
  useEffect(() => {
    let live = true;
    const check = () => get('/auth/me').then((m) => { if (live) { setRole(m.role); setKnown(true); } }).catch((e) => { if (live && e instanceof SessionExpired) ended(e.message); });
    void check();
    const sub = AppState.addEventListener('change', (st) => { if (st === 'active') void check(); }); // an admin may have changed it
    return () => { live = false; sub.remove(); };
  }, [ended]);
  const show = useCallback((t: Target) => {
    if (!UUID.test(t.id)) return;
    if (!navRef.isReady()) { waiting.current = t; return; }
    navRef.dispatch(StackActions.push(t.type === 'alert' ? 'Alert' : 'Approval', { id: t.id }));
  }, []);
  useEffect(() => { if (session.demo) return; void refreshDevice(); return onOpened(show); }, [session.demo, show]);
  const canWrite = !session.demo && known && (role === undefined || role === 'analyst' || role === 'admin');
  const me = useMemo(() => ({ session, role, canWrite, ended, openAccount: () => setAccount(true) }), [session, role, canWrite, ended]);
  const leave = () => { void signOut(); ended(''); };
  return <MeContext.Provider value={me}>
    <NavigationContainer ref={navRef} theme={theme} documentTitle={{ enabled: false }} onReady={() => { const t = waiting.current; waiting.current = null; if (t) show(t); }}>
      <Stack.Navigator screenOptions={{ headerTintColor: C.cyan, headerTitleStyle: { color: C.white, fontWeight: '800' }, headerStyle: { backgroundColor: C.bg }, headerBackTitle: 'Back', headerBackButtonDisplayMode: 'minimal', contentStyle: { backgroundColor: C.bg } }}>
        <Stack.Screen name="Home" component={Home} options={{ headerShown: false }} />
        <Stack.Screen name="Alert" component={AlertScreen} />
        <Stack.Screen name="Case" component={CaseScreen} />
        <Stack.Screen name="Event" component={EventScreen} />
        <Stack.Screen name="Asset" component={AssetScreen} />
        <Stack.Screen name="Approval" component={ApprovalScreen} options={{ title: 'Approval' }} />
        <Stack.Screen name="Triage" component={TriageScreen} options={{ title: 'AI triage report' }} />
        <Stack.Screen name="Approvals" component={ApprovalsScreen} />
        <Stack.Screen name="TriageList" component={TriageListScreen} options={{ title: 'AI triage' }} />
        <Stack.Screen name="Assets" component={AssetsScreen} />
        <Stack.Screen name="Network" component={NetworkScreen} />
        <Stack.Screen name="Device" component={DeviceScreen} />
        <Stack.Screen name="Probe" component={ProbeScreen} />
        <Stack.Screen name="Map" component={MapScreen} />
        <Stack.Screen name="Ports" component={PortsScreen} />
        <Stack.Screen name="Port" component={PortScreen} />
        <Stack.Screen name="Cves" component={CvesScreen} options={{ title: 'Vulnerabilities' }} />
        <Stack.Screen name="Traffic" component={TrafficScreen} />
        <Stack.Screen name="Configs" component={ConfigsScreen} options={{ title: 'Configuration' }} />
        <Stack.Screen name="Config" component={ConfigScreen} options={{ title: 'Configuration' }} />
        <Stack.Screen name="Computers" component={ComputersScreen} />
        <Stack.Screen name="Computer" component={ComputerScreen} />
        <Stack.Screen name="Remote" component={RemoteScreen} options={{ title: 'Remote control' }} />
        <Stack.Screen name="RemoteComputer" component={RemoteComputerScreen} options={{ title: 'Remote control' }} />
        <Stack.Screen name="RemoteUse" component={RemoteUseScreen} options={{ title: 'Remote use' }} />
        <Stack.Screen name="CloudApps" component={CloudAppsScreen} options={{ title: 'Cloud apps' }} />
        <Stack.Screen name="CloudApp" component={CloudAppScreen} options={{ title: 'Cloud app' }} />
        <Stack.Screen name="PhoneScan" component={PhoneScanScreen} options={{ title: 'Scan with this phone' }} />
        <Stack.Screen name="PhoneDevice" component={PhoneDeviceScreen} options={{ title: 'Device' }} />
        <Stack.Screen name="NearWifi" component={NearWifiScreen} options={{ title: 'Nearby Wi-Fi' }} />
        <Stack.Screen name="NetworkTools" component={NetworkToolsScreen} options={{ title: 'Network tools' }} />
        <Stack.Screen name="Sources" component={SourcesScreen} />
        <Stack.Screen name="Source" component={SourceScreen} options={{ title: 'Data source' }} />
        <Stack.Screen name="Notifications" component={NotificationsScreen} />
        <Stack.Screen name="Updates" component={UpdatesScreen} />
      </Stack.Navigator>
    </NavigationContainer>
    <Account visible={account} session={session} onClose={() => setAccount(false)} onSignOut={leave} onEnded={ended} />
  </MeContext.Provider>;
}
