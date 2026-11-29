import { useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Package, CheckCircle, Download, Trash2, Upload, ShieldCheck, RefreshCw, FileCode, BookOpen, Zap } from 'lucide-react';
import { installPack, listPacks, uninstallPack, uploadPack, type PackSummary } from '../api/packs';

function PackCard({ pack, onChange }: { pack: PackSummary; onChange: (msg: string) => void }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const done = (msg: string) => { qc.invalidateQueries({ queryKey: ['packs'] }); onChange(msg); };
  const install = useMutation({ mutationFn: () => installPack(pack.id),
    onSuccess: (r) => done(`${pack.name} ${r.version} installed: tests passed, ${r.rules.length} rules enabled, playbooks in dry-run.`),
    onError: (e: Error) => onChange(e.message) });
  const remove = useMutation({ mutationFn: () => uninstallPack(pack.id),
    onSuccess: (r) => done(`${pack.name} uninstalled (${r.rules_disabled} rules disabled; alert history kept).`),
    onError: (e: Error) => onChange(e.message) });
  const tests = pack.installed?.tests;
  const cases = tests ? tests.detection_cases.length + tests.playbook_cases.length : 0;

  return (
    <div className="cyber-card p-5 flex flex-col gap-3">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-cyber-text flex items-center gap-2">
            <Package className="w-4 h-4 text-cyber-accent" /> {pack.name}
          </h2>
          <p className="text-xs text-cyber-muted mt-0.5">
            {pack.id} · v{pack.version} · {pack.license} {pack.builtin ? '· built-in' : '· uploaded'}
          </p>
        </div>
        {pack.installed ? (
          <span className="text-xs text-cyber-success flex items-center gap-1 whitespace-nowrap">
            <CheckCircle className="w-3.5 h-3.5" /> v{pack.installed.version} installed
          </span>
        ) : <span className="text-xs text-cyber-muted">available</span>}
      </div>
      <p className="text-sm text-cyber-muted">{pack.description}</p>
      <div className="flex flex-wrap gap-3 text-xs text-cyber-text">
        <span className="flex items-center gap-1"><FileCode className="w-3.5 h-3.5" /> {pack.parsers.length} parser{pack.parsers.length === 1 ? '' : 's'}</span>
        <span className="flex items-center gap-1"><BookOpen className="w-3.5 h-3.5" /> {pack.rules.length} detections</span>
        <span className="flex items-center gap-1"><Zap className="w-3.5 h-3.5" /> {pack.playbooks.length} playbook{pack.playbooks.length === 1 ? '' : 's'}</span>
        {tests && <span className="flex items-center gap-1"><ShieldCheck className="w-3.5 h-3.5" /> {cases} test cases {tests.ok ? 'passed' : 'FAILED'}</span>}
        {pack.installed?.signed_by && <span className="text-cyber-muted">signed by {pack.installed.signed_by}</span>}
      </div>
      <button type="button" className="text-xs text-cyber-accent underline self-start" onClick={() => setOpen(!open)} aria-expanded={open}>
        {open ? 'Hide contents' : 'Show contents'}
      </button>
      {open && (
        <ul className="text-xs space-y-1 border-t border-cyber-border pt-2">
          {pack.rules.map((r) => (
            <li key={r.id} className="flex justify-between gap-2">
              <span className="text-cyber-text">{r.name}</span>
              <span className="text-cyber-muted font-mono">{r.severity} · {r.techniques.join(', ')}</span>
            </li>
          ))}
          {pack.playbooks.map((p) => <li key={p.id} className="text-cyber-text">Playbook: {p.name}</li>)}
        </ul>
      )}
      <div className="flex gap-2 mt-auto">
        {(!pack.installed || pack.update_available) && pack.builtin && (
          <button type="button" className="cyber-btn-primary text-sm flex items-center gap-1.5" disabled={install.isPending}
                  onClick={() => install.mutate()}>
            {install.isPending ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Download className="w-4 h-4" />}
            {pack.installed ? 'Upgrade' : 'Install'}
          </button>
        )}
        {pack.installed && (
          <button type="button" className="cyber-btn-secondary text-sm flex items-center gap-1.5" disabled={remove.isPending}
                  onClick={() => remove.mutate()}>
            <Trash2 className="w-4 h-4" /> Uninstall
          </button>
        )}
      </div>
    </div>
  );
}

export default function Packs() {
  const qc = useQueryClient();
  const { data = [], isLoading } = useQuery({ queryKey: ['packs'], queryFn: listPacks });
  const [msg, setMsg] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const upload = useMutation({
    mutationFn: uploadPack,
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ['packs'] }); setMsg(`${r.installed} ${r.version} uploaded, verified and installed.`); },
    onError: (e: Error) => setMsg(e.message),
  });
  const installed = data.filter((p) => p.installed).length;

  return (
    <div className="space-y-5">
      <div className="flex items-start justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-xl font-bold text-cyber-text flex items-center gap-2"><Package className="w-5 h-5 text-cyber-accent" /> Content Packs</h1>
          <p className="text-sm text-cyber-muted mt-1 max-w-3xl">
            Versioned bundles of parsers, detections and response playbooks for one product. A pack installs only if its own
            tests pass; uploaded packs must be signed by a trusted key. {data.length} available · {installed} installed.
          </p>
        </div>
        <div>
          <input ref={fileRef} type="file" accept=".tar.gz,.tgz,.zip" className="hidden" aria-label="Pack archive"
                 onChange={(e) => { const f = e.target.files?.[0]; if (f) upload.mutate(f); e.target.value = ''; }} />
          <button type="button" className="cyber-btn-secondary text-sm flex items-center gap-1.5" onClick={() => fileRef.current?.click()}
                  disabled={upload.isPending}>
            <Upload className="w-4 h-4" /> Upload signed pack
          </button>
        </div>
      </div>
      {msg && <div className="cyber-card px-4 py-2 text-sm text-cyber-text" role="status">{msg}</div>}
      {isLoading ? <p className="text-sm text-cyber-muted">Loading…</p> : (
        <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-4">
          {data.map((p) => <PackCard key={p.id} pack={p} onChange={setMsg} />)}
        </div>
      )}
    </div>
  );
}
