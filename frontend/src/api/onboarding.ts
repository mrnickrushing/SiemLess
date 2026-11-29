import client from './client';
import type { PaginatedResponse, SecurityEvent } from '../types';

export interface IngestToken {
  id: string;
  raw_token: string;
  description?: string;
  expires_at?: string | null;
}

/** Admin only: an API token that can only POST /ingest/* (see backend app/services/scopes.py). */
export async function createIngestToken(description: string): Promise<IngestToken> {
  const response = await client.post<IngestToken>('/admin/tokens', {
    scope: 'ingest',
    description,
    expires_in_days: 365,
  });
  return response.data;
}

/** Most recent event from a log_source, or null. Used to detect the first event from a new shipper. */
export async function latestEventFrom(logSource: string): Promise<SecurityEvent | null> {
  const response = await client.get<PaginatedResponse<SecurityEvent>>('/events', {
    params: { log_source: logSource, page_size: 1 },
  });
  return response.data.items?.[0] ?? null;
}

/** Send one sample line through the same endpoint a shipper uses. */
export async function sendTestEvent(logSource: string, line: string): Promise<{ stored: number; errors: number }> {
  const response = await client.post(`/ingest/lines`, line, {
    params: { log_source: logSource },
    headers: { 'Content-Type': 'text/plain' },
  });
  return response.data;
}
