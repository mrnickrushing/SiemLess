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
