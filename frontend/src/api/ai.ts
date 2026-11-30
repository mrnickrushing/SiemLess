import client from './client';

export interface AIStatus {
  enabled: boolean;
  configured: boolean;
  copilot_mode: 'llm' | 'offline';
  copilot_model: string;
  triage_model: string;
  auto_triage: { auto: string; paused: boolean; queued?: number; in_flight?: number; workers?: number; model?: string };
  budget: { daily_tokens: number; used_today: number; user_daily_tokens: number; used_today_by_you: number };
  knowledge_base: { doc_chunks: number; walkthroughs: number };
}

export interface WalkthroughSummary { id: string; title: string; summary?: string; steps: number }
export interface WalkthroughStep { title: string; body: string; link?: string; highlight?: string }
export interface Walkthrough { id: string; title: string; summary?: string; steps: WalkthroughStep[] }

export interface CopilotAction { type: 'run_query' | 'open_page' | 'walkthrough'; label: string; target: string }
export interface Citation { type: 'doc' | 'walkthrough'; id: string; title: string; url?: string }
export interface ToolEvent { tool: string; status: string; summary?: string }

export type CopilotEvent =
  | { type: 'meta'; conversation_id: string; mode: 'llm' | 'offline'; reason?: string }
  | { type: 'text'; delta: string }
  | ({ type: 'tool' } & ToolEvent)
  | { type: 'action'; action: CopilotAction }
  | { type: 'citations'; citations: Citation[] }
  | { type: 'done'; usage?: Record<string, number>; cost_usd?: number; model?: string }
  | { type: 'error'; error: string };

export interface CopilotContextPayload {
  route?: string;
  alert_id?: string;
  rule_id?: string;
  event_id?: string;
  case_id?: string;
}

export interface ConversationSummary { id: string; title: string; updated_at: string }
export interface StoredMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  mode?: string;
  actions?: CopilotAction[];
  citations?: Citation[];
  tool_events?: ToolEvent[];
  created_at: string;
}

export interface TriageRun {
  id: string;
  alert_id: string;
  trigger: 'auto' | 'manual';
  requested_by?: string;
  model: string;
  served_model?: string;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'refused' | 'cancelled' | 'skipped_budget';
  created_at?: string;
  started_at?: string;
  finished_at?: string;
  tool_calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cost_usd: number;
  latency_ms?: number;
  triage_report_id?: string;
  action_ids?: string[];
  error?: string;
}

export interface EventTriageResult {
  headline: string;
  verdict: 'malicious' | 'suspicious' | 'misconfiguration' | 'benign' | 'unclear';
  urgency: 'now' | 'today' | 'soon' | 'none';
  confidence: 'high' | 'medium' | 'low';
  what_it_is: string;
  why_it_matters: string;
  check_first: string[];
  what_to_fix: { target: string; problem: string }[];
  how_to_fix: { step: string; command: string | null; caution: string | null }[];
  tampering: boolean;
  nearby_events: number;
  alerts: { id: string; title: string; severity: string; status: string }[];
}
export interface EventTriage {
  available: boolean;
  status: 'none' | 'running' | 'done' | 'failed';
  result: EventTriageResult | null;
  error: string | null;
  model: string | null;
  requested_by: string | null;
  finished_at: string | null;
}

export async function getEventTriage(eventId: string): Promise<EventTriage> {
  return (await client.get<EventTriage>(`/ai/events/${encodeURIComponent(eventId)}/triage`)).data;
}

export async function triageEvent(eventId: string, again = false): Promise<EventTriage> {
  return (await client.post<EventTriage>(`/ai/events/${encodeURIComponent(eventId)}/triage${again ? '?again=true' : ''}`)).data;
}

export async function getAIStatus(): Promise<AIStatus> {
  return (await client.get<AIStatus>('/ai/status')).data;
}

export async function getWalkthroughs(): Promise<WalkthroughSummary[]> {
  return (await client.get<WalkthroughSummary[]>('/ai/walkthroughs')).data;
}

export async function getWalkthrough(id: string): Promise<Walkthrough> {
  return (await client.get<Walkthrough>(`/ai/walkthroughs/${encodeURIComponent(id)}`)).data;
}

export async function getConversations(): Promise<ConversationSummary[]> {
  return (await client.get<ConversationSummary[]>('/ai/conversations')).data;
}

export async function getConversation(id: string): Promise<{ id: string; title: string; messages: StoredMessage[] }> {
  return (await client.get(`/ai/conversations/${id}`)).data;
}

export async function deleteConversation(id: string): Promise<void> {
  await client.delete(`/ai/conversations/${id}`);
}

export async function triageAlertWithAI(alertId: string): Promise<{ run_id: string; status: string }> {
  return (await client.post(`/ai/triage/${alertId}`)).data;
}

export async function getTriageRuns(alertId?: string, limit = 10): Promise<TriageRun[]> {
  const q = new URLSearchParams({ limit: String(limit) });
  if (alertId) q.set('alert_id', alertId);
  return (await client.get<TriageRun[]>(`/ai/triage/runs?${q.toString()}`)).data;
}

export async function setAutoTriagePaused(paused: boolean): Promise<AIStatus['auto_triage']> {
  return (await client.post(`/ai/triage-control/${paused ? 'pause' : 'resume'}`)).data;
}

/**
 * Stream a copilot answer. The server sends Server-Sent Events over a POST
 * response, so this reads the body with fetch + ReadableStream (EventSource is GET-only).
 */
export async function streamCopilot(
  body: { message: string; conversation_id?: string | null; context: CopilotContextPayload },
  onEvent: (e: CopilotEvent) => void,
  signal?: AbortSignal,
): Promise<void> {
  const res = await fetch('/api/v1/ai/copilot/chat', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream' },
    body: JSON.stringify(body),
    signal,
  });
  if (res.status === 401) {
    window.location.href = '/login';
    return;
  }
  if (!res.ok || !res.body) {
    let detail = `The copilot request failed (${res.status})`;
    try {
      const j = await res.json();
      if (typeof j?.detail === 'string') detail = j.detail;
    } catch { /* not JSON */ }
    throw new Error(detail);
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    let idx: number;
    while ((idx = buf.indexOf('\n\n')) >= 0) {
      const frame = buf.slice(0, idx);
      buf = buf.slice(idx + 2);
      const data = frame.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trimStart()).join('\n');
      if (!data) continue;
      try {
        onEvent(JSON.parse(data) as CopilotEvent);
      } catch { /* ignore a malformed frame */ }
    }
  }
}
