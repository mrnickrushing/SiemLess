import { requireOptionalNativeModule } from 'expo';

export type Wifi = { cidr: string; address: string; interface: string; addresses: number; router: string | null; ssid: string | null; bssid: string | null };
export type Fact = { section: string; label: string; value: string };
type Events = { progress: (e: { what: string; done: number; total: number }) => void; found: (e: { ip: string; ms: number }) => void };
type Lan = {
  current(): Promise<Wifi | null>;
  sweep(cidr: string): Promise<{ ip: string; ms: number }[]>;
  inspect(cidr: string, ip: string, every: boolean): Promise<{ ports: number[]; facts: Fact[] }>;
  stop(): void;
  join(ssid: string, password: string): Promise<void>;
  leave(ssid: string): Promise<void>;
  addListener<E extends keyof Events>(name: E, f: Events[E]): { remove(): void };
};
/** Missing in builds from before the scanner. */
export default requireOptionalNativeModule<Lan>('LanScan');
