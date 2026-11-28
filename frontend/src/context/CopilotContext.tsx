import React, { createContext, useCallback, useContext, useMemo, useState } from 'react';

/** What the analyst is looking at, so the copilot can answer "explain this alert". */
export interface CopilotSelection {
  alert_id?: string;
  rule_id?: string;
  event_id?: string;
  case_id?: string;
}

interface CopilotContextValue {
  open: boolean;
  setOpen: (v: boolean) => void;
  toggle: () => void;
  selection: CopilotSelection;
  setSelection: (s: CopilotSelection) => void;
  /** Open the panel with a prefilled question (e.g. "Explain this alert"). */
  ask: (question: string) => void;
  pendingQuestion: string | null;
  consumeQuestion: () => string | null;
  /** Open the panel on a walkthrough. */
  startWalkthrough: (id: string) => void;
  walkthroughId: string | null;
  setWalkthroughId: (id: string | null) => void;
}

const Ctx = createContext<CopilotContextValue | null>(null);

export const CopilotProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [open, setOpen] = useState(false);
  const [selection, setSelectionState] = useState<CopilotSelection>({});
  const [pendingQuestion, setPendingQuestion] = useState<string | null>(null);
  const [walkthroughId, setWalkthroughId] = useState<string | null>(null);

  const setSelection = useCallback((s: CopilotSelection) => setSelectionState(s), []);
  const toggle = useCallback(() => setOpen((o) => !o), []);
  const ask = useCallback((q: string) => { setPendingQuestion(q); setOpen(true); }, []);
  const consumeQuestion = useCallback(() => {
    const q = pendingQuestion;
    setPendingQuestion(null);
    return q;
  }, [pendingQuestion]);
  const startWalkthrough = useCallback((id: string) => { setWalkthroughId(id); setOpen(true); }, []);

  const value = useMemo(() => ({
    open, setOpen, toggle, selection, setSelection, ask, pendingQuestion, consumeQuestion,
    startWalkthrough, walkthroughId, setWalkthroughId,
  }), [open, toggle, selection, setSelection, ask, pendingQuestion, consumeQuestion, startWalkthrough, walkthroughId]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
};

export function useCopilot(): CopilotContextValue {
  const v = useContext(Ctx);
  if (!v) throw new Error('useCopilot must be used inside CopilotProvider');
  return v;
}

/** Register the current selection while a component is mounted (e.g. the alert drawer). */
export function useCopilotSelection(sel: CopilotSelection): void {
  const v = useContext(Ctx);
  const key = JSON.stringify(sel);
  React.useEffect(() => {
    if (!v) return;
    v.setSelection(JSON.parse(key));
    return () => v.setSelection({});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
}
