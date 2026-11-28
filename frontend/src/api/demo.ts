import client from './client';

export interface DemoScenario {
  id: string;
  name: string;
  description: string;
  steps: string[];
  attack: string[];
  expects: string[];
}

export interface DemoRunResult {
  scenario: string;
  started_at: string;
  finished_at: string | null;
  events: number;
  alerts_fired: string[];
  expected: string[];
  missing: string[];
  case_id: string | null;
  triage_ids: string[];
  proposal_ids: string[];
  error: string | null;
}

export interface DemoStatus {
  enabled: boolean;
  replay_interval_minutes?: number;
  retention_hours?: number;
  running?: string | null;
  current_step?: string | null;
  step_index?: number;
  step_total?: number;
  last_result?: DemoRunResult | null;
  next_replay_at?: string | null;
  replay_cooldown_seconds?: number;
  scenarios?: DemoScenario[];
}

export async function getDemoStatus(): Promise<DemoStatus> {
  try {
    const { data } = await client.get<DemoStatus>('/demo/status');
    return data;
  } catch {
    return { enabled: false };
  }
}

export async function demoLogin(): Promise<string> {
  const { data } = await client.post('/auth/demo-login');
  return data.username as string;
}

export async function replayDemo(scenario?: string): Promise<{ started: boolean; scenario: string }> {
  const { data } = await client.post('/demo/replay', scenario ? { scenario } : {});
  return data;
}
