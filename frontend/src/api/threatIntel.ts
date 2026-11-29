import client from './client';
import type { ThreatIndicator, ThreatCheckResult, ThreatIndicatorFormData, PaginatedResponse } from '../types';

export interface ThreatIntelStats {
  total: number;
  by_type: Record<string, number>;
  by_severity: Record<string, number>;
  active: number;
}

export async function getThreatIndicators(
  page = 1,
  pageSize = 50,
  type?: string
): Promise<PaginatedResponse<ThreatIndicator>> {
  const params = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
  if (type) params.set('type', type);
  const response = await client.get<PaginatedResponse<ThreatIndicator>>(`/threat-intel?${params.toString()}`);
  return response.data;
}

export async function getThreatIntelStats(): Promise<ThreatIntelStats> {
  const response = await client.get<ThreatIntelStats>('/threat-intel/stats');
  return response.data;
}

export async function checkThreatIndicator(value: string): Promise<ThreatCheckResult> {
  const response = await client.get<ThreatCheckResult>(`/threat-intel/check?value=${encodeURIComponent(value)}`);
  return response.data;
}

export async function createThreatIndicator(data: ThreatIndicatorFormData): Promise<ThreatIndicator> {
  const response = await client.post<ThreatIndicator>('/threat-intel', data);
  return response.data;
}

export async function deleteThreatIndicator(id: string): Promise<void> {
  await client.delete(`/threat-intel/${id}`);
}

export interface ImportResult {
  imported: number;
  total: number;
  skipped: number;
  non_atomic_patterns?: number;
  revoked?: number;
}

/** JSON (a STIX 2.1 bundle or a list of indicators) or CSV. */
export async function importIndicators(file: File): Promise<ImportResult> {
  const form = new FormData();
  form.append('file', file);
  const response = await client.post<ImportResult>('/threat-intel/import', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
    timeout: 120000,
  });
  return response.data;
}

export interface RetroHuntMatch {
  indicator_type: string;
  value: string;
  events: number;
  first_seen: string;
  last_seen: string;
  hosts: string[];
  users: string[];
}

export interface RetroHuntResult {
  days: number;
  indicators_checked: number;
  indicators_matched: number;
  events_matched: number;
  alert_ids: string[];
  matches: RetroHuntMatch[];
}

export async function retroHunt(body: {
  values?: string[];
  source?: string;
  days: number;
  raise_alerts?: boolean;
}): Promise<RetroHuntResult> {
  const response = await client.post<RetroHuntResult>('/threat-intel/retro-hunt', body);
  return response.data;
}
