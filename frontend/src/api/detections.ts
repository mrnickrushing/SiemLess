import client from './client';
import type {
  DetectionMetrics,
  RuleTestRun,
  SigmaConflict,
  SigmaImportResponse,
  Suppression,
  SuppressionCreate,
} from '../types';

const asText = { responseType: 'text' as const, transformResponse: (d: unknown) => d };

export async function importSigma(body: {
  yaml: string;
  enable?: boolean;
  dry_run?: boolean;
  on_conflict?: SigmaConflict;
}): Promise<SigmaImportResponse> {
  const res = await client.post<SigmaImportResponse>('/detections/sigma/import', body);
  return res.data;
}

export async function exportAllSigma(enabledOnly = true): Promise<string> {
  const res = await client.get<string>(`/detections/sigma/export?enabled_only=${enabledOnly}`, asText);
  return res.data;
}

export async function exportRuleSigma(ruleId: string): Promise<string> {
  const res = await client.get<string>(`/rules/${ruleId}/sigma`, asText);
  return res.data;
}

export async function exportRuleYaml(ruleId: string): Promise<string> {
  const res = await client.get<string>(`/rules/${ruleId}/yaml`, asText);
  return res.data;
}

export async function runRuleTests(ruleId: string, cases?: unknown[]): Promise<RuleTestRun> {
  const res = await client.post<RuleTestRun>(`/rules/${ruleId}/run-tests`, cases ? { cases } : {});
  return res.data;
}

export async function getSuppressions(ruleId?: string): Promise<Suppression[]> {
  const q = ruleId ? `?rule_id=${encodeURIComponent(ruleId)}` : '';
  const res = await client.get<Suppression[]>(`/detections/suppressions${q}`);
  return res.data;
}

export async function createSuppression(body: SuppressionCreate): Promise<Suppression> {
  const res = await client.post<Suppression>('/detections/suppressions', body);
  return res.data;
}

export async function updateSuppression(id: string, body: Partial<Suppression>): Promise<Suppression> {
  const res = await client.patch<Suppression>(`/detections/suppressions/${id}`, body);
  return res.data;
}

export async function deleteSuppression(id: string): Promise<void> {
  await client.delete(`/detections/suppressions/${id}`);
}

export async function getDetectionMetrics(days = 30): Promise<DetectionMetrics> {
  const res = await client.get<DetectionMetrics>(`/detections/metrics?days=${days}`);
  return res.data;
}

// ─── Sigma sources (SigmaHQ sync) ─────────────────────────────────────────

export interface SigmaSyncRun {
  id: string;
  source_id: string;
  dry_run: boolean;
  status: 'ok' | 'unchanged' | 'failed' | 'running';
  revision: string | null;
  stats: Record<string, number>;
  error: string | null;
  triggered_by: string | null;
  started_at: string;
  finished_at: string | null;
  changes?: SigmaChange[];
}

export interface SigmaChange {
  change: 'new' | 'updated' | 'kept_local' | 'removed' | 'restored' | 'failed' | 'conflict';
  title?: string;
  rule_uid?: string;
  path?: string;
  level?: string;
  status?: string;
  reason?: string;
  enabled?: boolean;
  id?: string;
}

export interface SigmaSource {
  id: string;
  name: string;
  url: string;
  ref: string;
  include: string[];
  exclude: string[];
  min_status: 'experimental' | 'test' | 'stable';
  min_level: 'informational' | 'low' | 'medium' | 'high' | 'critical';
  enable_new: boolean;
  interval_hours: number;
  enabled: boolean;
  last_synced_at: string | null;
  last_revision: string | null;
  last_error: string | null;
  rules: { total: number; enabled: number; locally_edited: number };
  last_run: SigmaSyncRun | null;
}

export type SigmaSourceInput = Pick<
  SigmaSource,
  'name' | 'url' | 'ref' | 'include' | 'exclude' | 'min_status' | 'min_level' | 'enable_new' | 'interval_hours' | 'enabled'
>;

export async function listSigmaSources(): Promise<SigmaSource[]> {
  return (await client.get<{ items: SigmaSource[] }>('/detections/sigma/sources')).data.items;
}

export async function createSigmaSource(body: SigmaSourceInput): Promise<SigmaSource> {
  return (await client.post<SigmaSource>('/detections/sigma/sources', body)).data;
}

export async function updateSigmaSource(id: string, body: Partial<SigmaSourceInput>): Promise<SigmaSource> {
  return (await client.patch<SigmaSource>(`/detections/sigma/sources/${id}`, body)).data;
}

export async function deleteSigmaSource(id: string, disableRules = true): Promise<void> {
  await client.delete(`/detections/sigma/sources/${id}`, { params: { disable_rules: disableRules } });
}

/** Downloads and converts the whole repository, so this can take a while. */
export async function syncSigmaSource(id: string, dryRun: boolean, force = false): Promise<SigmaSyncRun> {
  return (
    await client.post<SigmaSyncRun>(`/detections/sigma/sources/${id}/sync`, { dry_run: dryRun, force }, { timeout: 300000 })
  ).data;
}

export async function resetSigmaRule(ruleId: string): Promise<void> {
  await client.post(`/detections/sigma/rules/${ruleId}/reset`);
}
