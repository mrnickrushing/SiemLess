import client from './client';
import type { Playbook, PlaybookRun, PlaybookStep, PaginatedResponse } from '../types';

/**
 * Fetches a paginated list of playbooks.
 *
 * @param params - Optional pagination parameters.
 * @param params.page - Page number to retrieve.
 * @param params.page_size - Number of items per page.
 * @returns A `PaginatedResponse<Playbook>` containing playbooks for the requested page.
 */
export async function getPlaybooks(params: {
  page?: number;
  page_size?: number;
} = {}): Promise<PaginatedResponse<Playbook>> {
  const q = new URLSearchParams();
  if (params.page !== undefined) q.set('page', String(params.page));
  if (params.page_size !== undefined) q.set('page_size', String(params.page_size));
  const res = await client.get(`/playbooks?${q.toString()}`);
  const raw = res.data;
  if (Array.isArray(raw)) {
    return { items: raw, total: raw.length, page: 1, page_size: raw.length, pages: 1 };
  }
  return raw as PaginatedResponse<Playbook>;
}

/**
 * Retrieve a playbook by its identifier.
 *
 * @param id - The playbook's unique identifier
 * @returns The requested Playbook
 */
export async function getPlaybook(id: string): Promise<Playbook> {
  const res = await client.get<Playbook>(`/playbooks/${id}`);
  return res.data;
}

/**
 * Create a new playbook.
 *
 * @param data - Playbook creation payload
 * @param data.name - Human-readable playbook name
 * @param data.description - Optional long-form description
 * @param data.trigger_on - Event or condition that triggers the playbook
 * @param data.conditions - Optional structured conditions evaluated before triggering
 * @param data.steps - Ordered list of steps that compose the playbook
 * @param data.enabled - Whether the playbook is enabled after creation
 * @returns The created `Playbook`
 */
export async function createPlaybook(data: {
  name: string;
  description?: string;
  trigger_on: string;
  conditions?: Record<string, unknown>;
  steps: PlaybookStep[];
  enabled?: boolean;
}): Promise<Playbook> {
  const res = await client.post<Playbook>('/playbooks', data);
  return res.data;
}

/**
 * Updates fields of a playbook identified by `id`.
 *
 * @param id - The playbook's unique identifier.
 * @param data - Partial set of playbook fields to update; may include `name`, `description`, `trigger_on`, `conditions`, `steps`, or `enabled`.
 * @returns The updated `Playbook`.
 */
export async function updatePlaybook(
  id: string,
  data: Partial<{
    name: string;
    description: string;
    trigger_on: string;
    conditions: Record<string, unknown>;
    steps: PlaybookStep[];
    enabled: boolean;
  }>
): Promise<Playbook> {
  const res = await client.patch<Playbook>(`/playbooks/${id}`, data);
  return res.data;
}

/**
 * Deletes the playbook identified by `id`.
 *
 * @param id - The ID of the playbook to delete
 */
export async function deletePlaybook(id: string): Promise<void> {
  await client.delete(`/playbooks/${id}`);
}

/**
 * Triggers a playbook run for the playbook identified by `id`.
 *
 * @param id - The playbook's unique identifier
 * @param alertId - Optional alert identifier to associate the run with a specific alert
 * @returns The created `PlaybookRun` representing the triggered execution
 */
export async function triggerPlaybook(id: string, alertId?: string): Promise<PlaybookRun> {
  const res = await client.post<PlaybookRun>(`/playbooks/${id}/trigger`, { alert_id: alertId });
  return res.data;
}

/**
 * Fetches paginated runs for a playbook.
 *
 * @param id - The playbook identifier to list runs for
 * @param params - Pagination options
 * @param params.page - Page number to retrieve
 * @param params.page_size - Number of items per page
 * @returns A paginated response containing `PlaybookRun` items
 */
export async function getPlaybookRuns(
  id: string,
  params: { page?: number; page_size?: number } = {}
): Promise<PaginatedResponse<PlaybookRun>> {
  const q = new URLSearchParams();
  if (params.page !== undefined) q.set('page', String(params.page));
  if (params.page_size !== undefined) q.set('page_size', String(params.page_size));
  const res = await client.get<PaginatedResponse<PlaybookRun>>(`/playbooks/${id}/runs?${q.toString()}`);
  return res.data;
}

// ---------------------------------------------------------------------------
// SOAR: playbook library, run audit trail, approvals
// ---------------------------------------------------------------------------

export interface SoarStep {
  id: string;
  name?: string;
  action: string;
  phase?: string;
  if?: string;
  params?: Record<string, unknown>;
  on_failure?: string;
  foreach?: string;
}

export interface SoarPlaybook {
  id: string;
  playbook_uid: string | null;
  name: string;
  description: string | null;
  trigger_config: { rules?: string[]; min_severity?: string; severity?: string; if?: string; cooldown_minutes?: number } | null;
  steps: SoarStep[];
  enabled: boolean;
  mode: 'dry_run' | 'live';
  source: string;
  severity: string | null;
  attack: string[];
  phases: string[];
  approval_steps: number;
  run_count: number;
  pending_approvals: number;
  last_run_status: string | null;
  last_triggered_at: string | null;
}

export interface SoarStepResult {
  id: string;
  name: string;
  action: string;
  phase?: string;
  status: string;
  mode: string;
  attempts?: number;
  error?: string;
}

export interface SoarRun {
  id: string;
  playbook_id: string;
  playbook_name: string | null;
  alert_id: string | null;
  triggered_by: string | null;
  mode: string;
  status: string;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  steps_total: number;
  steps_done: number;
  step_results?: SoarStepResult[];
}

export interface SoarApproval {
  id: string;
  run_id: string;
  playbook_name: string | null;
  step_id: string;
  alert_id: string | null;
  mode: string;
  title: string;
  summary: string | null;
  plan: { step?: string; action?: string; plan?: unknown }[];
  status: string;
  requested_at: string | null;
  expires_at: string | null;
}

export async function listSoarPlaybooks(): Promise<SoarPlaybook[]> {
  return (await client.get<SoarPlaybook[]>('/playbooks')).data;
}

export async function listSoarRuns(playbookId: string): Promise<SoarRun[]> {
  return (await client.get<{ items: SoarRun[] }>(`/playbooks/${playbookId}/runs?page_size=15`)).data.items;
}

export async function listApprovals(): Promise<SoarApproval[]> {
  return (await client.get<SoarApproval[]>('/playbooks/approvals?status=pending')).data;
}

export async function decideApproval(id: string, decision: 'approve' | 'reject', note?: string): Promise<void> {
  await client.post(`/playbooks/approvals/${id}/${decision}`, { note });
}

export async function setPlaybookMode(id: string, mode: 'dry_run' | 'live'): Promise<void> {
  await client.post(`/playbooks/${id}/mode`, { mode });
}

export async function setPlaybookEnabled(id: string, enabled: boolean): Promise<void> {
  await client.patch(`/playbooks/${id}`, { enabled });
}
