import { createNavigationContainerRef, useNavigation } from '@react-navigation/native';
import type { NativeStackNavigationProp, NativeStackScreenProps } from '@react-navigation/native-stack';

export type Routes = {
  Home: undefined;
  Alert: { id: string }; Case: { id: string }; Event: { id: string; triage?: boolean }; Asset: { id: string };
  Triage: { id: string }; Approval: { id: string };
  Approvals: undefined; TriageList: undefined; Assets: undefined; Network: undefined; Device: { id: string }; Probe: { id: string }; Map: { probe: string }; Ports: { device: string }; Port: { device: string; index: number }; Cves: { device: string }; Traffic: { probe: string; device?: string }; Configs: { device: string }; Config: { device: string; version: string }; Computers: undefined; Computer: { id: string }; Remote: undefined; RemoteComputer: { id: string }; RemoteUse: { id: string }; CloudApps: undefined; CloudApp: { id: string }; PhoneScan: undefined; PhoneDevice: { ip: string }; NearWifi: undefined; NetworkTools: { probe: string; target?: string }; Sources: undefined; Source: { id: string }; Notifications: undefined; Updates: undefined;
};
export type ScreenProps<T extends keyof Routes> = NativeStackScreenProps<Routes, T>;
export const navRef = createNavigationContainerRef<Routes>();
export const useNav = () => useNavigation<NativeStackNavigationProp<Routes>>();
