import React, { useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { format, parseISO } from 'date-fns';
import {
  X,
  Upload,
  Eye,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Plus,
  Trash2,
  ToggleLeft,
  ToggleRight,
} from 'lucide-react';
import toast from 'react-hot-toast';
import {
  createSuppression,
  deleteSuppression,
  getSuppressions,
  importSigma,
  runRuleTests,
  updateSuppression,
} from '../../api/detections';
import { LoadingSpinner } from '../shared/LoadingSpinner';
import type { CorrelationRule, RuleSource, SigmaConflict, SigmaImportResponse, Suppression } from '../../types';

// ─── Shared bits ───────────────────────────────────────────────────────────

const SOURCE_STYLE: Record<RuleSource, string> = {
  builtin: 'bg-emerald-900/30 text-emerald-400 border-emerald-700/40',
  sigma: 'bg-sky-900/30 text-sky-400 border-sky-700/40',
  custom: 'bg-cyber-border/40 text-cyber-muted border-cyber-border',
};

export const SourceBadge: React.FC<{ source?: RuleSource }> = ({ source = 'custom' }) => (
  <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded-sm border ${SOURCE_STYLE[source] ?? SOURCE_STYLE.custom}`}>
    {source}
  </span>
);

export const TechniqueChips: React.FC<{ rule: CorrelationRule }> = ({ rule }) => {
  const techs = rule.mitre_techniques?.length
    ? rule.mitre_techniques
    : rule.mitre_technique ? [rule.mitre_technique] : [];
  if (!techs.length) return <span className="text-xs text-cyber-muted">—</span>;
  return (
    <div className="flex flex-wrap gap-1 max-w-[180px]">
      {techs.map((t) => (
        <a key={t} href={`https://attack.mitre.org/techniques/${t.replace('.', '/')}/`} target="_blank" rel="noreferrer"
          className="text-[10px] font-mono px-1.5 py-0.5 rounded-sm bg-purple-900/30 text-purple-400 border border-purple-700/30 hover:bg-purple-900/50">
          {t}
        </a>
      ))}
    </div>
  );
};

const Modal: React.FC<{ title: string; onClose: () => void; wide?: boolean; children: React.ReactNode }> = ({
  title, onClose, wide, children,
}) => (
  <div className="fixed inset-0 z-50 flex items-center justify-center">
    <div className="absolute inset-0 bg-black/60 backdrop-blur-xs" onClick={onClose} />
    <div className={`relative bg-cyber-card border border-cyber-border rounded-xl shadow-2xl w-full ${wide ? 'max-w-4xl' : 'max-w-2xl'} max-h-[90vh] flex flex-col mx-4 animate-fade-in`}>
      <div className="flex items-center justify-between px-6 py-4 border-b border-cyber-border shrink-0">
        <h2 className="text-base font-semibold text-cyber-text">{title}</h2>
        <button onClick={onClose} className="p-1.5 rounded-sm text-cyber-muted hover:text-cyber-text hover:bg-cyber-border/40">
          <X className="w-5 h-5" />
        </button>
      </div>
      <div className="flex-1 overflow-y-auto p-6">{children}</div>
    </div>
  </div>
);

// ─── Sigma import ──────────────────────────────────────────────────────────

const SAMPLE = `title: Okta MFA Reset or Deactivated
id: 50e068d7-1e6b-4054-87e5-0a592c40c7e0
status: test
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventtype:
      - user.mfa.factor.deactivate
      - user.mfa.factor.reset_all
  condition: selection
level: medium
tags:
  - attack.persistence
  - attack.t1556.006
`;

export const SigmaImportModal: React.FC<{ onClose: () => void }> = ({ onClose }) => {
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const [yaml, setYaml] = useState('');
  const [enable, setEnable] = useState(true);
  const [onConflict, setOnConflict] = useState<SigmaConflict>('skip');
  const [result, setResult] = useState<SigmaImportResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);

  const mutation = useMutation({
    mutationFn: (dryRun: boolean) => importSigma({ yaml, enable, dry_run: dryRun, on_conflict: onConflict }),
    onSuccess: (data) => {
      setError(null);
      setResult(data);
      if (!data.dry_run) {
        qc.invalidateQueries({ queryKey: ['rules'] });
        qc.invalidateQueries({ queryKey: ['attack-coverage'] });
        toast.success(`Imported ${data.imported}, updated ${data.updated}, skipped ${data.skipped}`);
      }
    },
    onError: (err: Error) => { setResult(null); setError(err.message); },
  });

  const readFiles = async (files: FileList | null) => {
    if (!files?.length) return;
    const texts = await Promise.all(Array.from(files).map((f) => f.text()));
    setYaml(texts.map((t) => t.trim()).join('\n---\n'));
    setResult(null);
  };

  return (
    <Modal title="Import Sigma rules" onClose={onClose} wide>
      <div className="space-y-4">
        <p className="text-xs text-cyber-muted">
          Paste one or more Sigma rules (multi-document YAML, correlation rules included) or pick <code>.yml</code> files.
          Rules for log sources SiemLess doesn&apos;t ingest, or with status <code>deprecated</code>, are imported disabled.
        </p>
        <div className="flex items-center gap-2">
          <button type="button" onClick={() => fileRef.current?.click()} className="cyber-btn-secondary text-xs flex items-center gap-1.5">
            <Upload className="w-3.5 h-3.5" /> Choose files
          </button>
          <input ref={fileRef} type="file" accept=".yml,.yaml" multiple hidden onChange={(e) => readFiles(e.target.files)} />
          <button type="button" onClick={() => { setYaml(SAMPLE); setResult(null); }} className="text-xs text-cyber-accent hover:underline">
            Load example
          </button>
        </div>
        <textarea
          value={yaml}
          onChange={(e) => { setYaml(e.target.value); setResult(null); }}
          rows={12}
          spellCheck={false}
          placeholder="title: ...&#10;logsource: ...&#10;detection: ..."
          className="cyber-input w-full font-mono text-xs"
        />
        <div className="flex items-center gap-4 flex-wrap">
          <label className="flex items-center gap-2 text-xs text-cyber-text">
            <input type="checkbox" checked={enable} onChange={(e) => setEnable(e.target.checked)} className="accent-emerald-500" />
            Enable after import
          </label>
          <label className="flex items-center gap-2 text-xs text-cyber-muted">
            If a rule exists
            <select value={onConflict} onChange={(e) => setOnConflict(e.target.value as SigmaConflict)} className="cyber-select text-xs">
              <option value="skip">skip it</option>
              <option value="rename">import a renamed copy</option>
              <option value="update">update it</option>
            </select>
          </label>
          <div className="ml-auto flex gap-2">
            <button disabled={!yaml.trim() || mutation.isPending} onClick={() => mutation.mutate(true)}
              className="cyber-btn-secondary flex items-center gap-1.5">
              <Eye className="w-4 h-4" /> Preview
            </button>
            <button disabled={!yaml.trim() || mutation.isPending} onClick={() => mutation.mutate(false)}
              className="cyber-btn-primary flex items-center gap-1.5">
              {mutation.isPending ? <LoadingSpinner size="sm" /> : <Upload className="w-4 h-4" />} Import
            </button>
          </div>
        </div>

        {error && (
          <div className="text-xs text-cyber-danger bg-red-900/10 border border-red-700/30 rounded-lg p-3 flex gap-2">
            <XCircle className="w-4 h-4 shrink-0" /> Not convertible: {error}
          </div>
        )}

        {result && (
          <div className="space-y-2">
            <div className="text-xs text-cyber-muted">
              {result.dry_run
                ? `${result.results.length} rule(s) would be created`
                : `${result.imported} imported · ${result.updated} updated · ${result.skipped} skipped`}
            </div>
            {result.results.map((r) => (
              <div key={r.rule_uid + r.status} className="border border-cyber-border/50 rounded-lg p-3">
                <div className="flex items-center gap-2 text-sm">
                  {r.status === 'skipped'
                    ? <AlertTriangle className="w-4 h-4 text-yellow-400" />
                    : <CheckCircle2 className="w-4 h-4 text-emerald-400" />}
                  <span className="font-medium text-cyber-text flex-1">{r.name}</span>
                  <span className="text-[10px] font-mono text-cyber-muted">{r.rule_uid}</span>
                  <span className={`text-[10px] px-1.5 py-0.5 rounded-sm ${r.enabled ? 'bg-emerald-900/30 text-emerald-400' : 'bg-slate-700/40 text-slate-300'}`}>
                    {r.enabled ? 'enabled' : 'disabled'}
                  </span>
                  <span className="text-[10px] px-1.5 py-0.5 rounded-sm bg-cyber-border/40 text-cyber-muted">{r.status}</span>
                </div>
                {r.reason && <p className="text-xs text-yellow-400 mt-1">{r.reason}</p>}
                {r.warnings.map((w) => (
                  <p key={w} className="text-xs text-yellow-400/90 mt-1 flex gap-1.5"><AlertTriangle className="w-3 h-3 mt-0.5 shrink-0" />{w}</p>
                ))}
                {r.rule && (
                  <div className="mt-2">
                    <button onClick={() => setExpanded(expanded === r.rule_uid ? null : r.rule_uid)}
                      className="text-xs text-cyber-accent hover:underline">
                      {expanded === r.rule_uid ? 'Hide' : 'Show'} converted condition
                    </button>
                    {expanded === r.rule_uid && (
                      <pre className="mt-2 text-[11px] font-mono bg-cyber-bg/60 border border-cyber-border/40 rounded-sm p-2 overflow-x-auto text-cyber-text">
                        {JSON.stringify({
                          condition: r.rule.condition,
                          threshold: r.rule.threshold,
                          time_window: r.rule.time_window,
                          mitre_techniques: r.rule.mitre_techniques,
                        }, null, 2)}
                      </pre>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </Modal>
  );
};

// ─── Run tests ─────────────────────────────────────────────────────────────

export const RuleTestsModal: React.FC<{ rule: CorrelationRule; onClose: () => void }> = ({ rule, onClose }) => {
  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['rule-tests', rule.id],
    queryFn: () => runRuleTests(rule.id),
    retry: false,
  });
  return (
    <Modal title={`Test cases — ${rule.name}`} onClose={onClose}>
      {isLoading ? (
        <div className="flex justify-center py-10"><LoadingSpinner /></div>
      ) : isError ? (
        <div className="text-sm text-cyber-muted space-y-2">
          <p className="text-cyber-danger">{(error as Error).message}</p>
          <p>Library test suites live in <code className="font-mono">backend/detections/tests/</code>. Export this rule as YAML,
            add it to the library with positive and negative cases, and CI will run them on every change.</p>
        </div>
      ) : data && (
        <div className="space-y-3">
          <div className={`flex items-center gap-2 text-sm font-medium ${data.passed ? 'text-emerald-400' : 'text-cyber-danger'}`}>
            {data.passed ? <CheckCircle2 className="w-4 h-4" /> : <XCircle className="w-4 h-4" />}
            {data.results.filter((r) => r.passed).length}/{data.results.length} cases passed
            <button onClick={() => refetch()} disabled={isFetching} className="ml-auto cyber-btn-secondary text-xs">
              {isFetching ? 'Running…' : 'Re-run'}
            </button>
          </div>
          <div className="divide-y divide-cyber-border/30 border border-cyber-border/40 rounded-lg">
            {data.results.map((r) => (
              <div key={r.case} className="px-3 py-2 flex items-start gap-2 text-xs">
                {r.passed ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 mt-0.5" /> : <XCircle className="w-3.5 h-3.5 text-cyber-danger mt-0.5" />}
                <div className="flex-1">
                  <div className="text-cyber-text">{r.case}</div>
                  <div className="text-cyber-muted">
                    expect <span className="font-mono">{r.expect}</span> · {r.alerts} alert(s) · {r.matched_events}/{r.total_events} events matched
                    {r.suppressed ? ` · ${r.suppressed} suppressed` : ''}
                  </div>
                  {r.error && <div className="text-cyber-danger">{r.error}</div>}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </Modal>
  );
};

// ─── Suppressions ──────────────────────────────────────────────────────────

const OPS = ['equals', 'not_equals', 'contains', 'startswith', 'endswith', 'in', 'cidr', 'regex', 'wildcard'];

const parseValue = (op: string, raw: string): unknown => {
  if (op === 'in' || (op === 'cidr' && raw.includes(','))) return raw.split(',').map((v) => v.trim()).filter(Boolean);
  return raw;
};

export const SuppressionsModal: React.FC<{ rule: CorrelationRule; onClose: () => void }> = ({ rule, onClose }) => {
  const qc = useQueryClient();
  const key = ['suppressions', rule.id];
  const [form, setForm] = useState({ name: '', field: 'source_ip', op: 'equals', value: '', reason: '', expires: '', global: false });
  const { data = [], isLoading } = useQuery({ queryKey: key, queryFn: () => getSuppressions(rule.id) });

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: key });
    qc.invalidateQueries({ queryKey: ['rules'] });
  };

  const create = useMutation({
    mutationFn: () => createSuppression({
      rule_id: form.global ? null : rule.id,
      name: form.name,
      field: form.field,
      op: form.op,
      value: parseValue(form.op, form.value),
      reason: form.reason || undefined,
      expires_at: form.expires ? new Date(form.expires).toISOString() : null,
    }),
    onSuccess: () => {
      toast.success('Suppression added');
      setForm({ name: '', field: 'source_ip', op: 'equals', value: '', reason: '', expires: '', global: false });
      invalidate();
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const toggle = useMutation({
    mutationFn: (s: Suppression) => updateSuppression(s.id, { enabled: !s.enabled }),
    onSuccess: invalidate,
    onError: (e: Error) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (id: string) => deleteSuppression(id),
    onSuccess: () => { toast.success('Suppression removed'); invalidate(); },
    onError: (e: Error) => toast.error(e.message),
  });

  const fmt = (ts: string | null) => {
    if (!ts) return '—';
    try { return format(parseISO(ts), 'MMM dd, yyyy HH:mm'); } catch { return ts; }
  };

  return (
    <Modal title={`Suppressions — ${rule.name}`} onClose={onClose} wide>
      <div className="space-y-5">
        <p className="text-xs text-cyber-muted">
          Matching events are dropped before they count toward this rule&apos;s threshold, so you can tune noise without editing the
          rule&apos;s logic. {rule.suppressed_count ? `${rule.suppressed_count} events suppressed so far.` : ''}
        </p>

        <form
          onSubmit={(e) => { e.preventDefault(); create.mutate(); }}
          className="grid grid-cols-2 md:grid-cols-6 gap-2 items-end border border-cyber-border/40 rounded-lg p-3"
        >
          <div className="col-span-2">
            <label className="text-[10px] text-cyber-muted block mb-1">Name *</label>
            <input required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })}
              placeholder="Vulnerability scanner" className="cyber-input w-full text-xs" />
          </div>
          <div>
            <label className="text-[10px] text-cyber-muted block mb-1">Field *</label>
            <input required value={form.field} onChange={(e) => setForm({ ...form, field: e.target.value })}
              placeholder="source_ip, user, parsed_fields.x" className="cyber-input w-full text-xs font-mono" />
          </div>
          <div>
            <label className="text-[10px] text-cyber-muted block mb-1">Operator</label>
            <select value={form.op} onChange={(e) => setForm({ ...form, op: e.target.value })} className="cyber-select w-full text-xs">
              {OPS.map((o) => <option key={o} value={o}>{o}</option>)}
            </select>
          </div>
          <div className="col-span-2">
            <label className="text-[10px] text-cyber-muted block mb-1">Value * {form.op === 'in' && '(comma-separated)'}</label>
            <input required value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })}
              placeholder={form.op === 'cidr' ? '10.20.0.0/16' : '198.51.100.250'} className="cyber-input w-full text-xs font-mono" />
          </div>
          <div className="col-span-2 md:col-span-3">
            <label className="text-[10px] text-cyber-muted block mb-1">Reason</label>
            <input value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })}
              placeholder="Why this is safe to ignore" className="cyber-input w-full text-xs" />
          </div>
          <div>
            <label className="text-[10px] text-cyber-muted block mb-1">Expires</label>
            <input type="datetime-local" value={form.expires} onChange={(e) => setForm({ ...form, expires: e.target.value })}
              className="cyber-input w-full text-xs" />
          </div>
          <label className="flex items-center gap-1.5 text-[11px] text-cyber-muted pb-2" title="Apply to every rule (global allowlist)">
            <input type="checkbox" checked={form.global} onChange={(e) => setForm({ ...form, global: e.target.checked })} className="accent-emerald-500" />
            All rules
          </label>
          <button type="submit" disabled={create.isPending} className="cyber-btn-primary text-xs flex items-center justify-center gap-1">
            <Plus className="w-3.5 h-3.5" /> Add
          </button>
        </form>

        {isLoading ? (
          <div className="flex justify-center py-6"><LoadingSpinner /></div>
        ) : data.length === 0 ? (
          <p className="text-xs text-cyber-muted text-center py-6">No suppressions for this rule.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-cyber-muted border-b border-cyber-border">
                  <th className="py-2 pr-2">Name</th><th className="pr-2">Match</th><th className="pr-2">Scope</th>
                  <th className="pr-2 text-right">Hits</th><th className="pr-2">Last hit</th><th className="pr-2">Expires</th>
                  <th className="text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cyber-border/30">
                {data.map((s) => (
                  <tr key={s.id} className={s.enabled ? '' : 'opacity-50'}>
                    <td className="py-2 pr-2">
                      <div className="text-cyber-text">{s.name}</div>
                      {s.reason && <div className="text-cyber-muted">{s.reason}</div>}
                    </td>
                    <td className="pr-2 font-mono text-cyber-text">
                      {s.condition ? 'custom condition' : `${s.field} ${s.op} ${Array.isArray(s.value) ? s.value.join(', ') : String(s.value)}`}
                    </td>
                    <td className="pr-2 text-cyber-muted">{s.rule_id ? 'this rule' : 'all rules'}</td>
                    <td className="pr-2 text-right font-mono text-cyber-text">{s.hit_count}</td>
                    <td className="pr-2 text-cyber-muted">{fmt(s.last_hit_at)}</td>
                    <td className="pr-2 text-cyber-muted">{s.expires_at ? fmt(s.expires_at) : 'never'}</td>
                    <td className="text-right whitespace-nowrap">
                      <button onClick={() => toggle.mutate(s)} title={s.enabled ? 'Disable' : 'Enable'}
                        className={`p-1 ${s.enabled ? 'text-cyber-accent' : 'text-cyber-muted'}`}>
                        {s.enabled ? <ToggleRight className="w-5 h-5" /> : <ToggleLeft className="w-5 h-5" />}
                      </button>
                      <button onClick={() => confirm(`Delete suppression "${s.name}"?`) && remove.mutate(s.id)}
                        className="p-1 text-cyber-muted hover:text-red-400" title="Delete">
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </Modal>
  );
};

