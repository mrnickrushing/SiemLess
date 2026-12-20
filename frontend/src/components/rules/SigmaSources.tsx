import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { formatDistanceToNow, parseISO } from 'date-fns';
import { X, RefreshCw, Eye, Trash2, Plus, GitBranch, AlertTriangle } from 'lucide-react';
import toast from 'react-hot-toast';
import {
  createSigmaSource,
  deleteSigmaSource,
  listSigmaSources,
  syncSigmaSource,
  updateSigmaSource,
} from '../../api/detections';
import type { SigmaChange, SigmaSource, SigmaSourceInput, SigmaSyncRun } from '../../api/detections';
import { LoadingSpinner } from '../shared/LoadingSpinner';

const SIGMAHQ: SigmaSourceInput = {
  name: 'SigmaHQ',
  url: 'https://github.com/SigmaHQ/sigma',
  ref: 'master',
  include: ['rules/**/*.yml'],
  exclude: ['**/deprecated/**', '**/unsupported/**'],
  min_status: 'test',
  min_level: 'medium',
  enable_new: false,
  interval_hours: 24,
  enabled: true,
};

const CHANGE_LABEL: Record<SigmaChange['change'], { label: string; cls: string }> = {
  new: { label: 'New', cls: 'text-emerald-400' },
  updated: { label: 'Updated', cls: 'text-sky-400' },
  restored: { label: 'Restored', cls: 'text-sky-400' },
  kept_local: { label: 'Kept local edit', cls: 'text-amber-400' },
  removed: { label: 'Disabled', cls: 'text-cyber-muted' },
  failed: { label: "Didn't convert", cls: 'text-red-400' },
  conflict: { label: 'Conflict', cls: 'text-red-400' },
};
const ORDER: SigmaChange['change'][] = ['new', 'updated', 'restored', 'kept_local', 'removed', 'conflict', 'failed'];

const ago = (ts: string | null) => (ts ? formatDistanceToNow(parseISO(ts), { addSuffix: true }) : 'never');

const RunReport: React.FC<{ run: SigmaSyncRun }> = ({ run }) => {
  const [filter, setFilter] = useState<SigmaChange['change'] | 'all'>('all');
  if (run.status === 'failed') {
    return <p className="text-sm text-red-400">Sync failed: {run.error}</p>;
  }
  if (run.status === 'unchanged') {
    return <p className="text-sm text-cyber-muted">Upstream has not changed since the last sync ({run.revision?.slice(0, 12)}).</p>;
  }
  const changes = run.changes ?? [];
  const shown = filter === 'all' ? changes : changes.filter((c) => c.change === filter);
  const s = run.stats;
  return (
    <div className="space-y-3">
      <p className="text-sm text-cyber-muted">
        {run.dry_run ? 'Preview (nothing saved)' : 'Applied'} · revision {run.revision?.slice(0, 12) ?? 'n/a'} ·{' '}
        {s.files ?? 0} rule files read, {s.filtered ?? 0} outside the filters, {s.unchanged ?? 0} unchanged
      </p>
      <div className="flex flex-wrap gap-2 text-xs">
        <button onClick={() => setFilter('all')} className={`px-2 py-1 rounded-sm border border-cyber-border ${filter === 'all' ? 'bg-cyber-border/60' : ''}`}>
          All changes ({changes.length})
        </button>
        {ORDER.filter((k) => s[k]).map((k) => (
          <button key={k} onClick={() => setFilter(k)}
            className={`px-2 py-1 rounded-sm border border-cyber-border ${CHANGE_LABEL[k].cls} ${filter === k ? 'bg-cyber-border/60' : ''}`}>
            {CHANGE_LABEL[k].label} {s[k]}
          </button>
        ))}
      </div>
      {shown.length > 0 && (
        <div className="max-h-80 overflow-y-auto border border-cyber-border rounded-sm">
          <table className="w-full text-xs">
            <thead className="text-cyber-muted sticky top-0 bg-cyber-card">
              <tr><th className="text-left px-2 py-1">Change</th><th className="text-left px-2 py-1">Rule</th><th className="text-left px-2 py-1">Why</th></tr>
            </thead>
            <tbody>
              {shown.map((c, i) => (
                <tr key={`${c.rule_uid ?? c.path}-${i}`} className="border-t border-cyber-border align-top">
                  <td className={`px-2 py-1 whitespace-nowrap ${CHANGE_LABEL[c.change].cls}`}>{CHANGE_LABEL[c.change].label}</td>
                  <td className="px-2 py-1">
                    <div className="text-cyber-text">{c.title ?? c.rule_uid}</div>
                    {c.path && <div className="text-cyber-muted font-mono">{c.path}</div>}
                  </td>
                  <td className="px-2 py-1 text-cyber-muted">
                    {c.reason ?? (c.change === 'new' ? `${c.status ?? ''} · ${c.level ?? ''}${c.enabled ? ' · enabled' : ' · disabled for review'}` : '')}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {changes.length >= 2000 && <p className="text-xs text-cyber-muted">Only the first 2,000 changes are listed.</p>}
    </div>
  );
};

const SourceForm: React.FC<{ initial: SigmaSourceInput; onSave: (v: SigmaSourceInput) => void; saving: boolean; onCancel: () => void }> = ({
  initial, onSave, saving, onCancel,
}) => {
  const [v, setV] = useState<SigmaSourceInput>(initial);
  const set = <K extends keyof SigmaSourceInput>(k: K, val: SigmaSourceInput[K]) => setV((o) => ({ ...o, [k]: val }));
  const lines = (s: string) => s.split('\n').map((x) => x.trim()).filter(Boolean);
  return (
    <div className="space-y-3 border border-cyber-border rounded-lg p-4">
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-sm">
        <label className="space-y-1"><span className="text-xs text-cyber-muted">Name</span>
          <input className="cyber-input w-full" value={v.name} onChange={(e) => set('name', e.target.value)} /></label>
        <label className="space-y-1 md:col-span-2"><span className="text-xs text-cyber-muted">GitHub repository or .tar.gz URL</span>
          <input className="cyber-input w-full font-mono" value={v.url} onChange={(e) => set('url', e.target.value)} /></label>
        <label className="space-y-1"><span className="text-xs text-cyber-muted">Branch or tag</span>
          <input className="cyber-input w-full font-mono" value={v.ref} onChange={(e) => set('ref', e.target.value)} /></label>
        <label className="space-y-1"><span className="text-xs text-cyber-muted">Lowest status</span>
          <select className="cyber-select w-full" value={v.min_status} onChange={(e) => set('min_status', e.target.value as SigmaSourceInput['min_status'])}>
            <option value="stable">stable</option><option value="test">test and stable</option><option value="experimental">all (incl. experimental)</option>
          </select></label>
        <label className="space-y-1"><span className="text-xs text-cyber-muted">Lowest level</span>
          <select className="cyber-select w-full" value={v.min_level} onChange={(e) => set('min_level', e.target.value as SigmaSourceInput['min_level'])}>
            {['informational', 'low', 'medium', 'high', 'critical'].map((l) => <option key={l} value={l}>{l}</option>)}
          </select></label>
        <label className="space-y-1"><span className="text-xs text-cyber-muted">Include paths (one glob per line)</span>
          <textarea className="cyber-input w-full font-mono h-16" value={v.include.join('\n')} onChange={(e) => set('include', lines(e.target.value))} /></label>
        <label className="space-y-1"><span className="text-xs text-cyber-muted">Exclude paths</span>
          <textarea className="cyber-input w-full font-mono h-16" value={v.exclude.join('\n')} onChange={(e) => set('exclude', lines(e.target.value))} /></label>
        <div className="space-y-2">
          <label className="flex items-center gap-2 text-xs text-cyber-muted">Sync every
            <input type="number" min={1} max={720} className="cyber-input w-20" value={v.interval_hours}
              onChange={(e) => set('interval_hours', Number(e.target.value) || 24)} /> hours</label>
          <label className="flex items-center gap-2 text-xs text-cyber-text">
            <input type="checkbox" checked={v.enable_new} onChange={(e) => set('enable_new', e.target.checked)} />
            Enable new rules automatically
          </label>
          {v.enable_new && (
            <p className="text-[11px] text-amber-400 flex gap-1"><AlertTriangle className="w-3 h-3 mt-0.5" />
              Thousands of community rules alerting at once can bury your analysts. Leaving this off imports rules disabled for review.</p>
          )}
        </div>
      </div>
      <div className="flex gap-2 justify-end">
        <button onClick={onCancel} className="cyber-btn-secondary text-sm">Cancel</button>
        <button onClick={() => onSave(v)} disabled={saving || !v.name || !v.url} className="cyber-btn-primary text-sm">
          {saving ? 'Saving…' : 'Save source'}
        </button>
      </div>
    </div>
  );
};

export const SigmaSourcesModal: React.FC<{ onClose: () => void }> = ({ onClose }) => {
  const qc = useQueryClient();
  const { data: sources, isLoading } = useQuery({ queryKey: ['sigma-sources'], queryFn: listSigmaSources });
  const [form, setForm] = useState<{ id?: string; initial: SigmaSourceInput } | null>(null);
  const [report, setReport] = useState<SigmaSyncRun | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['sigma-sources'] });
    qc.invalidateQueries({ queryKey: ['rules'] });
  };

  const save = useMutation({
    mutationFn: (v: SigmaSourceInput) => (form?.id ? updateSigmaSource(form.id, v) : createSigmaSource(v)),
    onSuccess: () => { toast.success('Source saved'); setForm(null); refresh(); },
    onError: (e: Error) => toast.error(e.message),
  });

  const sync = async (s: SigmaSource, dryRun: boolean) => {
    setBusy(`${s.id}:${dryRun}`);
    try {
      const run = await syncSigmaSource(s.id, dryRun, !dryRun);
      setReport(run);
      if (!dryRun) refresh();
      if (run.status === 'failed') toast.error(run.error ?? 'Sync failed');
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const remove = async (s: SigmaSource) => {
    if (!window.confirm(`Unsubscribe from ${s.name}? Its ${s.rules.total} rules stay but are disabled.`)) return;
    try { await deleteSigmaSource(s.id, true); toast.success('Unsubscribed'); refresh(); } catch (e) { toast.error((e as Error).message); }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center">
      <div className="absolute inset-0 bg-black/60 backdrop-blur-xs" onClick={onClose} />
      <div className="relative bg-cyber-card border border-cyber-border rounded-xl shadow-2xl w-full max-w-5xl max-h-[90vh] flex flex-col mx-4">
        <div className="flex items-center justify-between px-6 py-4 border-b border-cyber-border">
          <div>
            <h2 className="text-base font-semibold text-cyber-text">Sigma sources</h2>
            <p className="text-xs text-cyber-muted">Keep SigmaHQ (or your own Sigma repository) in sync. Updates keep your enable/disable choices,
              suppressions and local edits; rules removed upstream are disabled, never deleted.</p>
          </div>
          <button onClick={onClose} className="p-1.5 rounded-sm text-cyber-muted hover:text-cyber-text" aria-label="Close"><X className="w-5 h-5" /></button>
        </div>
        <div className="flex-1 overflow-y-auto p-6 space-y-4">
          {isLoading && <LoadingSpinner />}
          {sources?.map((s) => (
            <div key={s.id} className="border border-cyber-border rounded-lg p-4 space-y-2">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <GitBranch className="w-4 h-4 text-sky-400" />
                    <span className="font-medium text-cyber-text">{s.name}</span>
                    {!s.enabled && <span className="text-[10px] text-cyber-muted border border-cyber-border rounded-sm px-1">paused</span>}
                  </div>
                  <div className="text-xs text-cyber-muted font-mono">{s.url} @ {s.ref}</div>
                  <div className="text-xs text-cyber-muted">
                    {s.min_status}+ · {s.min_level}+ · every {s.interval_hours} h · {s.rules.total} rules ({s.rules.enabled} enabled
                    {s.rules.locally_edited ? `, ${s.rules.locally_edited} edited here` : ''}) · last sync {ago(s.last_synced_at)}
                  </div>
                  {s.last_error && <div className="text-xs text-red-400">Last sync failed: {s.last_error}</div>}
                </div>
                <div className="flex gap-2">
                  <button onClick={() => sync(s, true)} disabled={!!busy} className="cyber-btn-secondary text-xs flex items-center gap-1">
                    <Eye className="w-3.5 h-3.5" />{busy === `${s.id}:true` ? 'Checking…' : 'Preview'}
                  </button>
                  <button onClick={() => sync(s, false)} disabled={!!busy} className="cyber-btn-primary text-xs flex items-center gap-1">
                    <RefreshCw className={`w-3.5 h-3.5 ${busy === `${s.id}:false` ? 'animate-spin' : ''}`} />{busy === `${s.id}:false` ? 'Syncing…' : 'Sync now'}
                  </button>
                  <button onClick={() => setForm({ id: s.id, initial: { ...s } })} className="cyber-btn-secondary text-xs">Edit</button>
                  <button onClick={() => remove(s)} className="p-1.5 text-cyber-muted hover:text-red-400" aria-label={`Unsubscribe from ${s.name}`}>
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
              {report?.source_id === s.id && <RunReport run={report} />}
            </div>
          ))}
          {form ? (
            <SourceForm initial={form.initial} saving={save.isPending} onSave={(v) => save.mutate(v)} onCancel={() => setForm(null)} />
          ) : (
            <div className="flex gap-2">
              {!sources?.some((s) => s.url.toLowerCase().includes('sigmahq/sigma')) && (
                <button onClick={() => setForm({ initial: SIGMAHQ })} className="cyber-btn-primary text-sm flex items-center gap-1">
                  <Plus className="w-4 h-4" />Subscribe to SigmaHQ
                </button>
              )}
              <button onClick={() => setForm({ initial: { ...SIGMAHQ, name: '', url: '' } })} className="cyber-btn-secondary text-sm flex items-center gap-1">
                <Plus className="w-4 h-4" />Add another source
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
