import client from './client';
import type { AttackCoverage } from '../types';

export type PlatformFilter = 'all' | 'cloud_identity' | 'endpoint' | 'network';

export async function getAttackCoverage(platform: PlatformFilter = 'all', days = 30): Promise<AttackCoverage> {
  const q = new URLSearchParams({ days: String(days) });
  if (platform !== 'all') q.set('platforms', platform);
  const res = await client.get<AttackCoverage>(`/attack/coverage?${q.toString()}`);
  return res.data;
}

export async function getNavigatorLayer(days = 30): Promise<Record<string, unknown>> {
  const res = await client.get<Record<string, unknown>>(`/attack/navigator-layer?days=${days}`);
  return res.data;
}
