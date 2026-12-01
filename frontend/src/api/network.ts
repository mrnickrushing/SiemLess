import client from './client';

export type DeviceFilter = 'all' | 'new' | 'down' | 'watched' | 'online' | 'risky' | 'problems';
export interface ProbeScan { id: string; endpoint_id: string; cidr: string; status: 'queued' | 'running' | 'completed' | 'failed'; error: string | null; created_by: string | null; created_at: string; finished_at: string | null; scanned: number; total: number; devices: number }
export interface Probe {
  id: string; hostname: string; online: boolean; isolated: boolean; networks: string[]; last_seen: string | null; scan_interval_hours: number; alert_new: boolean; cve_daily: boolean; snmp: boolean; flows: boolean; configs: boolean;
  internet_up: boolean | null; internet_latency_ms: number | null; outages: { start: string; end: string }[]; devices: number; scan: ProbeScan | null;
}
export interface CveCounts { total: number; exploited: number; critical: number; high: number }
export interface HealthSummary { cpu: number | null; mem: number | null; stale: boolean; problems: string[]; cves: CveCounts | null; cve_state: string | null }
export interface Port {
  index: number; name: string; alias: string | null; type: number; mac: string | null; enabled: boolean; up: boolean; speed: number; in_bps: number | null; out_bps: number | null; errors: number | null;
  watched: boolean; down_since: string | null; neighbours: string[]; learned: number;
}
export interface Cve { id: string; score: number | null; severity: string; description: string | null; published: string | null; exploited: boolean; versioned: boolean; conditional: boolean; ignored: boolean }
export interface Health {
  reported_at: string; answered_at: string | null; stale: boolean; error: string | null; problems: string[]; name: string | null; descr: string | null; model: string | null; firmware: string | null; serial: string | null;
  uptime_s: number | null; cpu: number | null; mem: number | null; mem_used: number | null; mem_total: number | null; ports: Port[]; history: { at: string; cpu: number | null; mem: number | null }[];
  cve: { product: string | null; product_name: string | null; why: string | null; given: boolean; state: 'queued' | 'checking' | 'done' | 'unknown' | 'failed' | null; at: string | null; partial: boolean; outdated: boolean; items: Cve[] };
}
export interface MapLink { how: 'reported' | 'seen' | 'shared'; port: string | null; far_port: string | null; up: boolean; speed: number; in_bps: number | null; out_bps: number | null }
export interface MapNode { id: string; device_id: string | null; label: string; ip: string | null; kind: string; state: string; problems: string[]; cves: CveCounts | null; managed: boolean; parent: string | null; depth: number; link: MapLink | null }
export interface NetworkMap { probe: string; networks: string[]; nodes: MapNode[]; unplaced: MapNode[]; hidden: number; loops: ({ from: string; to: string } & MapLink)[]; managed: number; mapped_at: string | null }
export interface Inspection { status: 'waiting' | 'done' | 'failed'; error: string | null; asked_at: string; asked_by: string; every: boolean; done_at: string | null; ports: number[]; facts: { section: string; label: string; value: string }[] }
export interface Device {
  id: string; endpoint_id: string; label: string; name: string | null; hostname: string | null; ip_address: string; mac_address: string | null; private_mac: boolean; kind: string;
  vendor: string | null;
  ports: { port: number; service: string | null }[]; risks: { port: number; why: string }[]; online: boolean; latency_ms: number | null; known: boolean; watched: boolean;
  watch_port: number | null; down_since: string | null; first_seen: string; last_seen: string; health?: HealthSummary | null;
}
export interface ConfigVersion { id: string; at: string; added: number | null; removed: number | null }
export interface Backup { type: string; reported_at: string; ok_at: string | null; error: string | null; failing: boolean; waiting: boolean; stale: boolean; versions: ConfigVersion[] }
export interface ConfigText extends ConfigVersion { text: string; lines: number; against: ConfigVersion | null; too_different: boolean; changes: { line: number; under: string | null; lines: { op: '=' | '+' | '-'; text: string }[] }[] | null }
export interface Amount { in: number; out: number }
export interface Talker extends Amount { ip: string; id: string | null; label: string }
export interface Traffic {
  hours: number; step_s: number; exporter: string | null; device: { ip: string; id: string | null; label: string } | null;
  exporters: { ip: string; label: string; format: string; sampled: boolean; peers: boolean; bad: number; reported_at: string; silent: boolean }[];
  total: Amount & { internal: number; v6: number; other: number }; series: ({ at: string } & Amount)[]; devices: Talker[]; apps: ({ name: string; ports: string[] } & Amount)[]; peers: Talker[];
}
export interface Sample { at: string; ok: number; failed: number; ms: number | null }
export interface DeviceDetail extends Omit<Device, 'health'> {
  inspect: boolean; inspection: Inspection | null;
  health: Health | null; config?: Backup | null;
  probe: string | null; probe_online: boolean; history: Sample[]; asset: { id: string; hostname: string; cve_count: number } | null;
  alerts: { id: string; title: string; severity: string; status: string; created_at: string }[];
}
export interface ToolRun { id: string; tool: 'ping' | 'dns' | 'port'; status: string; error: string | null; result: { address?: string; sent?: number; received?: number; ms?: number[]; ports?: Record<string, string>; addresses?: string[]; names?: string[] } | null }
export interface Overview { probes: Probe[]; summary: { devices: number; online: number; new: number; down: number; watched: number }; computers: number; apps: number }

export interface Computer {
  id: string; hostname: string | null; os: string | null; always_on: boolean; stale: boolean; reported_at: string; uptime_s: number; cpu: number | null; mem: number | null; disk: number | null;
  wifi: { name: string | null; signal: number; rate: number } | null; isolated: boolean; problems: string[];
}
export interface ComputerSample { at: string; cpu: number | null; mem: number | null; signal: number | null; in_bps: number | null; out_bps: number | null; gateway_ms: number | null; internet_ms: number | null; mbps: number | null }
export interface ComputerDetail extends Computer {
  cores: number; mem_used: number; mem_total: number; swap_used: number; swap_total: number; in_bps: number | null; out_bps: number | null; gateway_ms: number | null; internet_ms: number | null; mbps: number | null; mbps_at: string | null;
  disks: { name: string; used: number; total: number; percent: number; full: boolean }[]; services: { name: string; state: 'running' | 'stopped' | 'changing' | 'missing' | 'unknown' }[]; processes: { name: string; cpu: number; mem: number }[];
  ip_addresses: string[]; agent_version: string | null; hours: number; step_s: number; series: ComputerSample[];
}
export type AppState = 'new' | 'approved' | 'blocked';
export interface CloudApp { id: string; name: string; kind: string; kind_name: string; why: string | null; state: AppState; devices: number; installed: number; last_day: string | null; first_seen: string | null }
export interface CloudAppDetail extends Pick<CloudApp, 'id' | 'name' | 'kind_name' | 'why' | 'state' | 'first_seen'> {
  domains: string[]; decided_by: string | null; decided_at: string | null; days: number;
  devices: { endpoint_id: string; ip: string | null; device_id: string | null; label: string | null; days: number; last_day: string }[]; installed: { endpoint_id: string; label: string }[];
}

export interface RemoteOffer { services: string[]; commands: string[]; reboot: boolean; terminal: boolean; tunnels: string[]; phones: string[]; computers: string[] }
export interface RemoteComputer { id: string; hostname: string | null; os: string | null; online: boolean; offers: RemoteOffer }
export type RemoteStatus = 'waiting' | 'sent' | 'running' | 'done' | 'failed' | 'refused' | 'expired' | 'stopped';
export interface RemoteUse { id: string; endpoint_id: string; host: string; kind: 'restart' | 'reboot' | 'run' | 'session'; target: string; approver: string | null; status: RemoteStatus; requested_by: string; reason: string; created_at: string; began_at: string | null; ended_at: string | null; stopped_by: string | null; transferred_kb: number; output: string }
export interface RemoteOverview { enabled: boolean; may_use: boolean; computers: RemoteComputer[]; uses: RemoteUse[] }

const id = encodeURIComponent;
export const getNetwork = async () => (await client.get<Overview>('/network')).data;
export const getDevices = async (show: DeviceFilter, search: string, page: number) =>
  (await client.get<{ total: number; page_size: number; items: Device[] }>('/network/devices', { params: { show, search: search || undefined, page, page_size: 50 } })).data;
export const getDevice = async (d: string) => (await client.get<DeviceDetail>(`/network/devices/${id(d)}`)).data;
export const changeDevice = async (d: string, body: { name?: string; known?: boolean; watched?: boolean; watch_port?: number }) => (await client.patch<Device>(`/network/devices/${id(d)}`, body)).data;
export const inspectDevice = async (d: string, every: boolean) => (await client.post<Inspection>(`/network/devices/${id(d)}/inspect`, { every })).data;
export const forgetDevice = async (d: string) => { await client.delete(`/network/devices/${id(d)}`); };
export const changeProbe = async (p: string, body: { scan_interval_hours?: number; alert_new?: boolean; cve_daily?: boolean }) => { await client.patch(`/network/probes/${id(p)}`, body); };
export const getProbeHistory = async (p: string) => (await client.get<Sample[]>(`/network/probes/${id(p)}/history`)).data;
export const startScan = async (endpoint_id: string, cidr: string) => (await client.post<ProbeScan>('/network/scans', { endpoint_id, cidr })).data;
export const startTool = async (body: { endpoint_id: string; tool: string; target: string; ports: number[] }) => (await client.post<ToolRun>('/network/tools', body)).data;
export const getTool = async (t: string) => (await client.get<ToolRun>(`/network/tools/${id(t)}`)).data;
export const getMap = async (p: string) => (await client.get<NetworkMap>(`/network/probes/${id(p)}/map`)).data;
export const getTraffic = async (d: string, port: number) => (await client.get<{ at: string; in: number; out: number }[]>(`/network/devices/${id(d)}/ports/${port}`)).data;
export const watchPort = async (d: string, name: string, watched: boolean) => { await client.post(`/network/devices/${id(d)}/ports`, { name, watched }); };
export const setProduct = async (d: string, product: string) => { await client.put(`/network/devices/${id(d)}/product`, { product }); };
export const checkCves = async (d: string) => { await client.post(`/network/devices/${id(d)}/cves`); };
export const ignoreCve = async (d: string, cve: string, ignored: boolean) => { await client.patch(`/network/devices/${id(d)}/cves/${id(cve)}`, { ignored }); };

export const getFlows = async (p: string, hours: number, exporter: string, device: string) => (await client.get<Traffic>(`/network/probes/${id(p)}/traffic`, { params: { hours, exporter: exporter || undefined, device: device || undefined } })).data;
export const getConfig = async (d: string, version: string) => (await client.get<ConfigText>(`/network/devices/${id(d)}/configs/${id(version)}`)).data;
export const backUpNow = async (d: string) => { await client.post(`/network/devices/${id(d)}/configs`); };

export const getComputers = async () => (await client.get<Computer[]>('/network/computers')).data;
export const getComputer = async (c: string, hours: number) => (await client.get<ComputerDetail>(`/network/computers/${id(c)}`, { params: { hours } })).data;
export const getApps = async () => (await client.get<{ apps: CloudApp[]; watching: number; known: number; days: number }>('/network/apps')).data;
export const getApp = async (a: string) => (await client.get<CloudAppDetail>(`/network/apps/${id(a)}`)).data;
export const decideApp = async (a: string, state: AppState) => { await client.patch(`/network/apps/${id(a)}`, { state }); };

export const getRemote = async () => (await client.get<RemoteOverview>('/remote')).data;
export const openRemote = async (endpoint_id: string, reason: string) => (await client.post<{ id: string; code: string; minutes: number }>('/remote/sessions', { endpoint_id, reason })).data;
export const stopRemote = async (u: string) => { await client.post(`/remote/uses/${id(u)}/stop`); };

/** Marks what is new right now as known. The list comes in pages, and marking shortens it. */
export async function markAllKnown(): Promise<void> {
  for (;;) {
    const { items } = (await client.get<{ items: Device[] }>('/network/devices', { params: { show: 'new', page_size: 200 } })).data;
    if (!items.length) return;
    const { marked } = (await client.post<{ marked: number }>('/network/devices/known', { ids: items.map((d) => d.id) })).data;
    if (!marked) return;
  }
}
