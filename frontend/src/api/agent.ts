import client from './client';
import type { AgentAction, AgentAuditEntry, AgentTriageReport } from '../types';

export async function getAgentActions(status?: string, limit = 50): Promise<AgentAction[]> {
  const q = new URLSearchParams({ limit: String(limit) });
  if (status) q.set('status', status);
  const res = await client.get<AgentAction[]>(`/agent/actions?${q.toString()}`);
  return res.data;
}

export async function decideAgentAction(
  id: string,
  decision: 'approve' | 'reject',
  note?: string,
): Promise<AgentAction> {
  const res = await client.post<AgentAction>(`/agent/actions/${id}/${decision}`, { note: note || null });
  return res.data;
}

export async function getTriageReports(params: { status?: string; alert_id?: string; limit?: number } = {}): Promise<AgentTriageReport[]> {
  const q = new URLSearchParams({ limit: String(params.limit ?? 50) });
  if (params.status) q.set('status', params.status);
  if (params.alert_id) q.set('alert_id', params.alert_id);
  const res = await client.get<AgentTriageReport[]>(`/agent/triage?${q.toString()}`);
  return res.data;
}

export async function decideTriage(
  id: string,
  decision: 'accept' | 'discard',
  note?: string,
): Promise<AgentTriageReport> {
  const res = await client.post<AgentTriageReport>(`/agent/triage/${id}/${decision}`, { note: note || null });
  return res.data;
}

export async function getAgentAudit(limit = 200, deniedOnly = false): Promise<AgentAuditEntry[]> {
  const res = await client.get<AgentAuditEntry[]>(`/agent/audit?limit=${limit}&denied_only=${deniedOnly}`);
  return res.data;
}
