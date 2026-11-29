import client from './client';

export interface EndpointRow {
  id: string; hostname: string; os: string; os_version: string | null; arch: string | null;
  agent_version: string | null; ip_addresses: string[]; last_seen: string | null; online: boolean;
  isolated: boolean; atomic_enabled: boolean; capabilities: { atomic_tests?: string[] };
}
export interface PurpleRun {
  id: string; hostname: string; test_id: string; technique: string; expected_rules: string[];
  status: 'queued' | 'executed' | 'detected' | 'missed' | 'failed'; created_at: string;
  details: { time_to_detect_seconds?: number; agent_output?: string };
}
export interface AtomicTest { technique: string; name: string; os: string; expected_rules: string[]; needs: string }

export const listEndpoints = async (): Promise<EndpointRow[]> => (await client.get('/endpoints')).data;
export const isolateEndpoint = async (id: string, reason: string) => (await client.post(`/endpoints/${id}/isolate`, { reason })).data;
export const releaseEndpoint = async (id: string, reason: string) => (await client.post(`/endpoints/${id}/unisolate`, { reason })).data;
export const atomicCatalog = async (): Promise<Record<string, AtomicTest>> => (await client.get('/purple/catalog')).data;
export const purpleRuns = async (): Promise<PurpleRun[]> => (await client.get('/purple/runs')).data;
export const startPurpleRun = async (endpoint_id: string, test_id: string) =>
  (await client.post('/purple/runs', { endpoint_id, test_id })).data;
