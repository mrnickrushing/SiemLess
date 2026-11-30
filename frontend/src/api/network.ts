import client from './client';

export type DeviceFilter = 'all' | 'new' | 'down' | 'watched' | 'online' | 'risky';
export interface ProbeScan { id: string; endpoint_id: string; cidr: string; status: 'queued' | 'running' | 'completed' | 'failed'; error: string | null; created_by: string | null; created_at: string; finished_at: string | null; scanned: number; total: number; devices: number }
export interface Probe {
  id: string; hostname: string; online: boolean; isolated: boolean; networks: string[]; last_seen: string | null; scan_interval_hours: number; alert_new: boolean;
  internet_up: boolean | null; internet_latency_ms: number | null; outages: { start: string; end: string }[]; devices: number; scan: ProbeScan | null;
}
export interface Device {
  id: string; endpoint_id: string; label: string; name: string | null; hostname: string | null; ip_address: string; mac_address: string | null; private_mac: boolean; kind: string;
  ports: { port: number; service: string | null }[]; risks: { port: number; why: string }[]; online: boolean; latency_ms: number | null; known: boolean; watched: boolean;
  watch_port: number | null; down_since: string | null; first_seen: string; last_seen: string;
}
export interface Sample { at: string; ok: number; failed: number; ms: number | null }
export interface DeviceDetail extends Device {
  probe: string | null; probe_online: boolean; history: Sample[]; asset: { id: string; hostname: string; cve_count: number } | null;
  alerts: { id: string; title: string; severity: string; status: string; created_at: string }[];
}
export interface ToolRun { id: string; tool: 'ping' | 'dns' | 'port'; status: string; error: string | null; result: { address?: string; sent?: number; received?: number; ms?: number[]; ports?: Record<string, string>; addresses?: string[]; names?: string[] } | null }
export interface Overview { probes: Probe[]; summary: { devices: number; online: number; new: number; down: number; watched: number } }

const id = encodeURIComponent;
export const getNetwork = async () => (await client.get<Overview>('/network')).data;
export const getDevices = async (show: DeviceFilter, search: string, page: number) =>
  (await client.get<{ total: number; page_size: number; items: Device[] }>('/network/devices', { params: { show, search: search || undefined, page, page_size: 50 } })).data;
export const getDevice = async (d: string) => (await client.get<DeviceDetail>(`/network/devices/${id(d)}`)).data;
export const changeDevice = async (d: string, body: { name?: string; known?: boolean; watched?: boolean; watch_port?: number }) => (await client.patch<Device>(`/network/devices/${id(d)}`, body)).data;
export const forgetDevice = async (d: string) => { await client.delete(`/network/devices/${id(d)}`); };
export const changeProbe = async (p: string, body: { scan_interval_hours?: number; alert_new?: boolean }) => { await client.patch(`/network/probes/${id(p)}`, body); };
export const getProbeHistory = async (p: string) => (await client.get<Sample[]>(`/network/probes/${id(p)}/history`)).data;
export const startScan = async (endpoint_id: string, cidr: string) => (await client.post<ProbeScan>('/network/scans', { endpoint_id, cidr })).data;
export const startTool = async (body: { endpoint_id: string; tool: string; target: string; ports: number[] }) => (await client.post<ToolRun>('/network/tools', body)).data;
export const getTool = async (t: string) => (await client.get<ToolRun>(`/network/tools/${id(t)}`)).data;

/** Marks what is new right now as known. The list comes in pages, and marking shortens it. */
export async function markAllKnown(): Promise<void> {
  for (;;) {
    const { items } = (await client.get<{ items: Device[] }>('/network/devices', { params: { show: 'new', page_size: 200 } })).data;
    if (!items.length) return;
    const { marked } = (await client.post<{ marked: number }>('/network/devices/known', { ids: items.map((d) => d.id) })).data;
    if (!marked) return;
  }
}
