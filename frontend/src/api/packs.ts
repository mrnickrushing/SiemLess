import client from './client';

export interface PackRule { id: string; name: string; severity: string; techniques: string[] }
export interface PackSummary {
  id: string; name: string; version: string; description: string; author: string; license: string;
  tags: string[]; references: string[]; parsers: string[]; rules: PackRule[];
  playbooks: { id: string; name: string }[]; digest: string; readme: string; builtin: boolean;
  installed: null | {
    version: string; source: string; signed_by: string | null; installed_by: string; installed_at: string | null;
    tests: { ok: boolean; detection_cases: unknown[]; playbook_cases: unknown[] } | null;
  };
  update_available: boolean;
}

export const listPacks = async (): Promise<PackSummary[]> => (await client.get('/packs')).data;
export const installPack = async (id: string) => (await client.post(`/packs/${id}/install`, null, { timeout: 120000 })).data;
export const uninstallPack = async (id: string) => (await client.delete(`/packs/${id}`)).data;
export async function uploadPack(file: File) {
  const form = new FormData();
  form.append('file', file);
  return (await client.post('/packs/upload', form, { headers: { 'Content-Type': 'multipart/form-data' }, timeout: 120000 })).data;
}
