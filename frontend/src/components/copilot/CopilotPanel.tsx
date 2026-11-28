import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Sparkles, X, Send, Square, Play, Copy, ExternalLink, BookOpen, History, MessageSquare,
  ChevronLeft, ChevronRight, Trash2, Wrench, Plus, Compass,
} from 'lucide-react';
import toast from 'react-hot-toast';
import {
  getAIStatus, getWalkthroughs, getWalkthrough, getConversations, getConversation, deleteConversation,
  streamCopilot, type CopilotAction, type Citation, type ToolEvent, type CopilotContextPayload,
} from '../../api/ai';
import { useCopilot } from '../../context/CopilotContext';
import { useReadOnly } from '../../context/AuthContext';
import Markdown from './Markdown';

interface ChatMessage {
  role: 'user' | 'assistant';
  content: string;
  tools: ToolEvent[];
  actions: CopilotAction[];
  citations: Citation[];
  mode?: 'llm' | 'offline';
  reason?: string;
  error?: string;
  streaming?: boolean;
  costUsd?: number;
}

const PAGE_NAMES: Record<string, string> = {
  '/': 'Security Overview', '/alerts': 'Alert Queue', '/events': 'Event Explorer', '/rules': 'Detection Rules',
  '/search': 'Threat Hunt', '/mitre': 'ATT&CK Coverage', '/cases': 'Cases', '/agent': 'Agent Activity',
  '/playbooks': 'Playbooks', '/settings': 'System Settings', '/connectors': 'Connectors', '/ueba': 'UEBA',
  '/threat-intel': 'Threat Intel', '/assets': 'Assets', '/compliance': 'Compliance', '/watchlist': 'Watchlist',
  '/detections/metrics': 'Detection Metrics', '/saved-searches': 'Saved Searches',
};

function pageName(path: string): string {
  if (PAGE_NAMES[path]) return PAGE_NAMES[path];
  const base = '/' + (path.split('/')[1] || '');
  return PAGE_NAMES[base] || path;
}

function suggestions(path: string, hasAlert: boolean): string[] {
  if (hasAlert) return ['Explain this alert and what I should check first', 'Is this alert likely a false positive?', 'Write a hunt query for related activity'];
  if (path.startsWith('/alerts')) return ['How do I triage an alert?', 'Show me the open critical alerts', 'How do I suppress a noisy rule?'];
  if (path.startsWith('/search')) return ['Write a query: failed Okta logins by source IP', 'How does the pipe query language work?', 'Find processes spawned by Office apps'];
  if (path.startsWith('/rules')) return ['How do I import a Sigma rule?', 'How are detections tested in CI?', 'Which ATT&CK tactics have no coverage?'];
  if (path.startsWith('/mitre')) return ['Where are my biggest ATT&CK coverage gaps?', 'How do I export a Navigator layer?'];
  if (path.startsWith('/agent')) return ['How do I approve an agent proposal?', 'What can the AI triage agent do?'];
  return ['How do I send my first logs?', 'Give me a tour of SiemLess', 'What happened in the last 24 hours?'];
}

/** Point at an element after navigating: scroll it into view and pulse a highlight ring. */
function highlight(selector?: string): void {
  if (!selector) return;
  let tries = 0;
  const tick = () => {
    let el: Element | null = null;
    try { el = document.querySelector(selector); } catch { return; }
    if (!el && tries++ < 10) { window.setTimeout(tick, 150); return; }
    if (!el) return;
    el.scrollIntoView({ block: 'center', behavior: 'smooth' });
    el.classList.add('copilot-highlight');
    window.setTimeout(() => el?.classList.remove('copilot-highlight'), 4000);
  };
  window.setTimeout(tick, 100);
}

const CopilotPanel: React.FC = () => {
  const {
    open, setOpen, toggle, selection, pendingQuestion, consumeQuestion,
    walkthroughId, setWalkthroughId, startWalkthrough,
  } = useCopilot();
  const location = useLocation();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const readOnly = useReadOnly();
  const [tab, setTab] = useState<'ask' | 'walkthroughs' | 'history'>('ask');
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [step, setStep] = useState(0);
  const abortRef = useRef<AbortController | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  const { data: status } = useQuery({ queryKey: ['ai', 'status'], queryFn: getAIStatus, enabled: open, staleTime: 60_000, retry: false });
  const { data: walkthroughs } = useQuery({ queryKey: ['ai', 'walkthroughs'], queryFn: getWalkthroughs, enabled: open, staleTime: Infinity });
  const { data: walkthrough } = useQuery({
    queryKey: ['ai', 'walkthrough', walkthroughId], queryFn: () => getWalkthrough(walkthroughId as string),
    enabled: open && !!walkthroughId, staleTime: Infinity,
  });
  const { data: conversations } = useQuery({
    queryKey: ['ai', 'conversations'], queryFn: getConversations, enabled: open && tab === 'history', retry: false,
  });

  // Ctrl/Cmd+J toggles the panel from anywhere; Escape closes it.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === 'j') {
        e.preventDefault();
        toggle();
      } else if (e.key === 'Escape' && open) {
        setOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, toggle, setOpen]);

  useEffect(() => { if (walkthroughId) { setTab('walkthroughs'); setStep(0); } }, [walkthroughId]);
  useEffect(() => { if (open && tab === 'ask') window.setTimeout(() => inputRef.current?.focus(), 50); }, [open, tab]);
  useEffect(() => { scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight }); }, [messages]);

  const context: CopilotContextPayload = { route: location.pathname + location.search, ...selection };

  const send = useCallback(async (text: string) => {
    const message = text.trim();
    if (!message || busy) return;
    setInput('');
    setTab('ask');
    setBusy(true);
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setMessages((m) => [...m, { role: 'user', content: message, tools: [], actions: [], citations: [] },
      { role: 'assistant', content: '', tools: [], actions: [], citations: [], streaming: true }]);
    const patch = (fn: (a: ChatMessage) => ChatMessage) =>
      setMessages((m) => [...m.slice(0, -1), fn(m[m.length - 1])]);
    try {
      await streamCopilot({ message, conversation_id: conversationId, context }, (e) => {
        switch (e.type) {
          case 'meta': setConversationId(e.conversation_id); patch((a) => ({ ...a, mode: e.mode, reason: e.reason })); break;
          case 'text': patch((a) => ({ ...a, content: a.content + e.delta })); break;
          case 'tool': patch((a) => {
            const tools = [...a.tools];
            const idx = tools.map((t) => t.tool).lastIndexOf(e.tool);
            const ev = { tool: e.tool, status: e.status, summary: e.summary };
            if (idx >= 0 && tools[idx].status === 'running') tools[idx] = ev; else tools.push(ev);
            return { ...a, tools };
          }); break;
          case 'action': patch((a) => ({ ...a, actions: [...a.actions, e.action] })); break;
          case 'citations': patch((a) => ({ ...a, citations: e.citations })); break;
          case 'error': patch((a) => ({ ...a, error: e.error })); break;
          case 'done': patch((a) => ({ ...a, streaming: false, costUsd: e.cost_usd })); break;
        }
      }, ctrl.signal);
    } catch (err) {
      if ((err as Error).name !== 'AbortError') patch((a) => ({ ...a, error: (err as Error).message }));
    } finally {
      patch((a) => ({ ...a, streaming: false }));
      setBusy(false);
      abortRef.current = null;
      qc.invalidateQueries({ queryKey: ['ai', 'conversations'] });
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [busy, conversationId, location.pathname, location.search, selection]);

  // "Explain this alert" buttons elsewhere prefill a question.
  useEffect(() => {
    if (open && pendingQuestion) {
      const q = consumeQuestion();
      if (q) void send(q);
    }
  }, [open, pendingQuestion, consumeQuestion, send]);

  const copy = (t: string) => { void navigator.clipboard?.writeText(t); toast.success('Copied'); };

  const runAction = (a: CopilotAction) => {
    if (a.type === 'run_query') navigate(`/search?q=${encodeURIComponent(a.target)}`);
    else if (a.type === 'open_page' && a.target.startsWith('/') && !a.target.startsWith('//')) navigate(a.target);
    else if (a.type === 'walkthrough') startWalkthrough(a.target);
  };

  const newChat = () => { abortRef.current?.abort(); setMessages([]); setConversationId(null); setTab('ask'); };

  const loadConversation = async (id: string) => {
    try {
      const c = await getConversation(id);
      setConversationId(c.id);
      setMessages(c.messages.map((m) => ({
        role: m.role, content: m.content, tools: m.tool_events ?? [], actions: m.actions ?? [],
        citations: m.citations ?? [], mode: m.mode as ChatMessage['mode'],
      })));
      setTab('ask');
    } catch (e) { toast.error((e as Error).message); }
  };

  const offline = status ? status.copilot_mode === 'offline' || !status.enabled : false;
  const steps = walkthrough?.steps ?? [];
  const cur = steps[Math.min(step, Math.max(steps.length - 1, 0))];

  return (
    <>
      {!open && (
        <button type="button" onClick={() => setOpen(true)} aria-label="Open the SiemLess copilot (Ctrl+J)"
          title="Ask the copilot (Ctrl/⌘+J)"
          className="fixed bottom-5 right-5 z-40 flex items-center gap-2 pl-3 pr-4 py-2.5 rounded-full bg-cyber-accent text-cyber-bg font-semibold text-sm shadow-lg shadow-cyber-accent/20 hover:bg-cyber-accent-dim transition-colors">
          <Sparkles className="w-4 h-4" /> Copilot
          <kbd className="hidden sm:inline text-[10px] font-mono bg-cyber-bg/20 rounded px-1">⌘J</kbd>
        </button>
      )}

      <aside role="dialog" aria-label="SiemLess copilot" aria-hidden={!open}
        className={`fixed inset-y-0 right-0 z-50 w-full sm:w-[440px] bg-cyber-card border-l border-cyber-border shadow-2xl flex flex-col transition-transform duration-300 ${open ? 'translate-x-0' : 'translate-x-full pointer-events-none'}`}>
        {/* Header */}
        <div className="flex items-center gap-2 px-4 py-3 border-b border-cyber-border">
          <div className="w-7 h-7 rounded-lg bg-cyber-accent/10 border border-cyber-accent/30 flex items-center justify-center">
            <Sparkles className="w-4 h-4 text-cyber-accent" />
          </div>
          <div className="min-w-0">
            <p className="text-sm font-semibold text-cyber-text leading-tight">SiemLess Copilot</p>
            <p className="text-[11px] text-cyber-muted truncate">
              {status ? (offline ? 'Offline mode · answers from the docs' : `AI · ${status.copilot_model}`) : '…'}
            </p>
          </div>
          <button type="button" onClick={newChat} title="New chat" className="ml-auto p-1.5 rounded text-cyber-muted hover:text-cyber-text hover:bg-cyber-border/40"><Plus className="w-4 h-4" /></button>
          <button type="button" onClick={() => setOpen(false)} aria-label="Close copilot" className="p-1.5 rounded text-cyber-muted hover:text-cyber-text hover:bg-cyber-border/40"><X className="w-4 h-4" /></button>
        </div>

        {/* Tabs */}
        <div className="flex border-b border-cyber-border text-xs">
          {([['ask', 'Ask', MessageSquare], ['walkthroughs', 'How do I…?', BookOpen], ['history', 'History', History]] as const).map(([id, label, Icon]) => (
            <button key={id} type="button" onClick={() => setTab(id)}
              className={`flex-1 flex items-center justify-center gap-1.5 py-2 border-b-2 transition-colors ${tab === id ? 'border-cyber-accent text-cyber-accent' : 'border-transparent text-cyber-muted hover:text-cyber-text'}`}>
              <Icon className="w-3.5 h-3.5" />{label}
            </button>
          ))}
        </div>

        {tab === 'ask' && (
          <>
            <div ref={scrollRef} className="flex-1 overflow-y-auto px-4 py-3 space-y-4">
              {offline && messages.length === 0 && (
                <div className="text-xs rounded-md border border-amber-600/40 bg-amber-900/20 text-amber-300 p-2.5">
                  No Anthropic API key is configured, so the copilot runs in <b>offline mode</b>: it searches the
                  SiemLess docs and walkthroughs and links you to them. Set <code className="font-mono">ANTHROPIC_API_KEY</code> to enable AI answers.
                </div>
              )}
              {messages.length === 0 && (
                <div className="space-y-2">
                  <p className="text-xs text-cyber-muted">Try asking</p>
                  {suggestions(location.pathname, !!selection.alert_id).map((s) => (
                    <button key={s} type="button" onClick={() => void send(s)}
                      className="w-full text-left text-sm px-3 py-2 rounded-md border border-cyber-border hover:border-cyber-accent/50 hover:bg-cyber-border/20 text-cyber-text transition-colors">
                      {s}
                    </button>
                  ))}
                </div>
              )}
              {messages.map((m, i) => m.role === 'user' ? (
                <div key={i} className="flex justify-end">
                  <div className="max-w-[85%] rounded-lg rounded-br-sm bg-cyber-accent/15 border border-cyber-accent/30 px-3 py-2 text-sm text-cyber-text whitespace-pre-wrap">{m.content}</div>
                </div>
              ) : (
                <div key={i} className="space-y-2">
                  {m.tools.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {m.tools.map((t, j) => (
                        <span key={j} title={t.summary || t.status}
                          className={`inline-flex items-center gap-1 text-[10px] font-mono px-1.5 py-0.5 rounded border ${t.status === 'running' ? 'border-cyber-accent/40 text-cyber-accent animate-pulse' : t.status === 'error' ? 'border-red-700/50 text-red-400' : 'border-cyber-border text-cyber-muted'}`}>
                          <Wrench className="w-2.5 h-2.5" />{t.tool}
                        </span>
                      ))}
                    </div>
                  )}
                  {m.content ? <Markdown text={m.content} onCopyCode={copy} /> : m.streaming && (
                    <p className="text-sm text-cyber-muted animate-pulse">Thinking…</p>
                  )}
                  {m.error && <p className="text-xs text-red-400">{m.error}</p>}
                  {m.actions.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {m.actions.map((a, j) => (
                        <div key={j} className="inline-flex">
                          <button type="button" onClick={() => runAction(a)}
                            className={`inline-flex items-center gap-1 text-xs px-2 py-1 border border-cyber-accent/40 text-cyber-accent hover:bg-cyber-accent/10 ${a.type === 'run_query' ? 'rounded-l' : 'rounded'}`}>
                            {a.type === 'run_query' ? <Play className="w-3 h-3" /> : a.type === 'walkthrough' ? <Compass className="w-3 h-3" /> : <ExternalLink className="w-3 h-3" />}
                            {a.label}
                          </button>
                          {a.type === 'run_query' && (
                            <button type="button" onClick={() => copy(a.target)} title="Copy query"
                              className="px-1.5 rounded-r border border-l-0 border-cyber-accent/40 text-cyber-accent hover:bg-cyber-accent/10"><Copy className="w-3 h-3" /></button>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                  {m.citations.length > 0 && (
                    <div className="text-[11px] text-cyber-muted">
                      <span className="mr-1">Sources:</span>
                      {m.citations.map((c, j) => (
                        <span key={j} className="mr-2">
                          {c.type === 'walkthrough'
                            ? <button type="button" onClick={() => startWalkthrough(c.id)} className="underline hover:text-cyber-text">{c.title}</button>
                            : c.url && /^https:\/\//.test(c.url)
                              ? <a href={c.url} target="_blank" rel="noopener noreferrer" className="underline hover:text-cyber-text">{c.title}</a>
                              : c.title}
                        </span>
                      ))}
                    </div>
                  )}
                  {m.mode === 'offline' && !m.streaming && <p className="text-[10px] uppercase tracking-wide text-amber-400/80">offline · docs search</p>}
                  {typeof m.costUsd === 'number' && m.costUsd > 0 && <p className="text-[10px] text-cyber-muted">${m.costUsd.toFixed(4)}</p>}
                </div>
              ))}
            </div>
            <div className="border-t border-cyber-border p-3">
              <div className="flex items-center gap-1.5 mb-2 text-[11px] text-cyber-muted">
                <span className="px-1.5 py-0.5 rounded bg-cyber-bg border border-cyber-border">{pageName(location.pathname)}</span>
                {selection.alert_id && <span className="px-1.5 py-0.5 rounded bg-cyber-bg border border-cyber-accent/40 text-cyber-accent font-mono">alert {selection.alert_id.slice(0, 8)}</span>}
                {selection.rule_id && <span className="px-1.5 py-0.5 rounded bg-cyber-bg border border-cyber-border font-mono">rule {selection.rule_id.slice(0, 8)}</span>}
                {selection.event_id && <span className="px-1.5 py-0.5 rounded bg-cyber-bg border border-cyber-border font-mono">event {selection.event_id.slice(0, 8)}</span>}
              </div>
              <form onSubmit={(e) => { e.preventDefault(); void send(input); }} className="flex items-end gap-2">
                <textarea ref={inputRef} value={input} onChange={(e) => setInput(e.target.value)} rows={2} maxLength={4000}
                  onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); void send(input); } }}
                  placeholder={selection.alert_id ? 'Ask about this alert…' : 'How do I…? / write a query for…'}
                  className="cyber-input flex-1 resize-none" />
                {busy ? (
                  <button type="button" onClick={() => abortRef.current?.abort()} aria-label="Stop" className="cyber-btn-secondary px-3"><Square className="w-4 h-4" /></button>
                ) : (
                  <button type="submit" aria-label="Send" disabled={!input.trim()} className="cyber-btn-primary px-3 disabled:opacity-40"><Send className="w-4 h-4" /></button>
                )}
              </form>
              <p className="mt-1.5 text-[10px] text-cyber-muted">Read-only: the copilot can look things up and suggest queries, never change anything.</p>
            </div>
          </>
        )}

        {tab === 'walkthroughs' && (
          <div className="flex-1 overflow-y-auto px-4 py-3">
            {!walkthroughId || !walkthrough ? (
              <div className="space-y-2">
                {(walkthroughs ?? []).map((w) => (
                  <button key={w.id} type="button" onClick={() => setWalkthroughId(w.id)}
                    className="w-full text-left px-3 py-2.5 rounded-md border border-cyber-border hover:border-cyber-accent/50 hover:bg-cyber-border/20 transition-colors">
                    <p className="text-sm font-medium text-cyber-text">{w.title}</p>
                    {w.summary && <p className="text-xs text-cyber-muted mt-0.5">{w.summary}</p>}
                    <p className="text-[10px] text-cyber-muted mt-1">{w.steps} steps</p>
                  </button>
                ))}
              </div>
            ) : (
              <div>
                <button type="button" onClick={() => setWalkthroughId(null)} className="text-xs text-cyber-muted hover:text-cyber-text flex items-center gap-1 mb-2">
                  <ChevronLeft className="w-3 h-3" /> All walkthroughs
                </button>
                <p className="text-sm font-semibold text-cyber-text">{walkthrough.title}</p>
                <div className="flex gap-1 my-3">
                  {steps.map((_, j) => (
                    <button key={j} type="button" aria-label={`Step ${j + 1}`} onClick={() => setStep(j)}
                      className={`h-1.5 flex-1 rounded-full ${j <= step ? 'bg-cyber-accent' : 'bg-cyber-border'}`} />
                  ))}
                </div>
                {cur && (
                  <div className="rounded-md border border-cyber-border p-3">
                    <p className="text-[11px] text-cyber-muted">Step {step + 1} of {steps.length}</p>
                    <p className="text-sm font-medium text-cyber-text mb-1">{cur.title}</p>
                    <Markdown text={cur.body} onCopyCode={copy} />
                    {cur.link && (
                      <button type="button" onClick={() => { navigate(cur.link as string); highlight(cur.highlight); }}
                        className="mt-2 inline-flex items-center gap-1 text-xs px-2 py-1 rounded border border-cyber-accent/40 text-cyber-accent hover:bg-cyber-accent/10">
                        <ExternalLink className="w-3 h-3" /> Show me ({pageName(cur.link)})
                      </button>
                    )}
                  </div>
                )}
                <div className="flex justify-between mt-3">
                  <button type="button" disabled={step === 0} onClick={() => setStep((s) => s - 1)} className="cyber-btn-secondary text-xs px-3 py-1.5 disabled:opacity-40 inline-flex items-center gap-1">
                    <ChevronLeft className="w-3 h-3" /> Back
                  </button>
                  {step < steps.length - 1 ? (
                    <button type="button" onClick={() => setStep((s) => s + 1)} className="cyber-btn-primary text-xs px-3 py-1.5 inline-flex items-center gap-1">
                      Next <ChevronRight className="w-3 h-3" />
                    </button>
                  ) : (
                    <button type="button" onClick={() => setWalkthroughId(null)} className="cyber-btn-primary text-xs px-3 py-1.5">Done</button>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {tab === 'history' && (
          <div className="flex-1 overflow-y-auto px-4 py-3 space-y-1.5">
            {(conversations ?? []).length === 0 && <p className="text-xs text-cyber-muted">No saved conversations yet.</p>}
            {(conversations ?? []).map((c) => (
              <div key={c.id} className="flex items-center gap-2 group">
                <button type="button" onClick={() => void loadConversation(c.id)}
                  className={`flex-1 min-w-0 text-left px-3 py-2 rounded-md border hover:bg-cyber-border/20 ${c.id === conversationId ? 'border-cyber-accent/50' : 'border-cyber-border'}`}>
                  <p className="text-sm text-cyber-text truncate">{c.title}</p>
                  <p className="text-[10px] text-cyber-muted">{new Date(c.updated_at).toLocaleString()}</p>
                </button>
                {!readOnly && <button type="button" aria-label="Delete conversation"
                  onClick={async () => { await deleteConversation(c.id).catch(() => undefined); if (c.id === conversationId) newChat(); qc.invalidateQueries({ queryKey: ['ai', 'conversations'] }); }}
                  className="p-1.5 text-cyber-muted hover:text-red-400 opacity-0 group-hover:opacity-100"><Trash2 className="w-3.5 h-3.5" /></button>}
              </div>
            ))}
          </div>
        )}
      </aside>
    </>
  );
};

export default CopilotPanel;
