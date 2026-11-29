import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Laptop, ShieldOff, ShieldCheck, FlaskConical, Circle, Play } from 'lucide-react';
import { atomicCatalog, isolateEndpoint, listEndpoints, purpleRuns, releaseEndpoint, startPurpleRun } from '../api/endpoints';

const STATUS_STYLE: Record<string, string> = {
  detected: 'text-cyber-success', missed: 'text-cyber-danger', failed: 'text-cyber-warning',
  executed: 'text-cyber-info', queued: 'text-cyber-muted',
};

function ago(iso: string | null): string {
  if (!iso) return 'never';
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  return s < 90 ? `${s}s ago` : s < 5400 ? `${Math.round(s / 60)}m ago` : `${Math.round(s / 3600)}h ago`;
}

export default function Endpoints() {
  const qc = useQueryClient();
  const fleet = useQuery({ queryKey: ['endpoints'], queryFn: listEndpoints, refetchInterval: 10000 });
  const catalog = useQuery({ queryKey: ['atomic-catalog'], queryFn: atomicCatalog });
  const runs = useQuery({ queryKey: ['purple-runs'], queryFn: purpleRuns, refetchInterval: 10000 });
  const [msg, setMsg] = useState<string | null>(null);
  const [target, setTarget] = useState('');
  const [testId, setTestId] = useState('');
  const refresh = () => { qc.invalidateQueries({ queryKey: ['endpoints'] }); qc.invalidateQueries({ queryKey: ['purple-runs'] }); };
  const act = useMutation({
    mutationFn: ({ id, kind }: { id: string; kind: 'isolate' | 'release' }) => {
      const reason = window.prompt(kind === 'isolate' ? 'Reason for isolating this host?' : 'Reason for releasing this host?');
      if (!reason) throw new Error('Cancelled');
      return kind === 'isolate' ? isolateEndpoint(id, reason) : releaseEndpoint(id, reason);
    },
    onSuccess: () => { setMsg('Command queued; the agent picks it up within one poll interval.'); refresh(); },
    onError: (e: Error) => setMsg(e.message),
  });
  const run = useMutation({
    mutationFn: () => startPurpleRun(target, testId),
    onSuccess: () => { setMsg('Atomic test queued. SiemLess will mark it detected or missed.'); refresh(); },
    onError: (e: Error) => setMsg(e.message),
  });
  const labHosts = (fleet.data ?? []).filter((e) => e.atomic_enabled);
  const tested = new Map<string, string>();
  (runs.data ?? []).slice().reverse().forEach((r) => { if (['detected', 'missed', 'failed'].includes(r.status)) tested.set(r.technique, r.status); });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-cyber-text flex items-center gap-2"><Laptop className="w-5 h-5 text-cyber-accent" /> Endpoints</h1>
        <p className="text-sm text-cyber-muted mt-1 max-w-3xl">
          Hosts running the SiemLess agent: log shipping, file integrity monitoring, software inventory and one-click
          network isolation (the host keeps talking only to SiemLess). See agent/README.md to install it.
        </p>
      </div>
      {msg && <div className="cyber-card px-4 py-2 text-sm text-cyber-text" role="status">{msg}</div>}

      <div className="cyber-card overflow-x-auto">
        <table className="w-full text-sm">
          <thead><tr className="text-left text-xs text-cyber-muted border-b border-cyber-border">
            <th className="px-4 py-2">Host</th><th className="px-4 py-2">OS</th><th className="px-4 py-2">Agent</th>
            <th className="px-4 py-2">Last seen</th><th className="px-4 py-2">State</th><th className="px-4 py-2" />
          </tr></thead>
          <tbody>
            {(fleet.data ?? []).map((e) => (
              <tr key={e.id} className="border-b border-cyber-border/50">
                <td className="px-4 py-2 text-cyber-text">
                  <span className="flex items-center gap-2">
                    <Circle className={`w-2.5 h-2.5 ${e.online ? 'fill-cyber-success text-cyber-success' : 'text-cyber-muted'}`} aria-label={e.online ? 'online' : 'offline'} />
                    {e.hostname}
                  </span>
                  <span className="text-xs text-cyber-muted">{e.ip_addresses.join(', ')}</span>
                </td>
                <td className="px-4 py-2 text-cyber-muted">{e.os} {e.arch}</td>
                <td className="px-4 py-2 text-cyber-muted">{e.agent_version}{e.atomic_enabled && <span className="ml-2 text-xs text-cyber-warning">lab</span>}</td>
                <td className="px-4 py-2 text-cyber-muted">{ago(e.last_seen)}</td>
                <td className="px-4 py-2">{e.isolated
                  ? <span className="text-cyber-danger flex items-center gap-1"><ShieldOff className="w-4 h-4" /> isolated</span>
                  : <span className="text-cyber-success flex items-center gap-1"><ShieldCheck className="w-4 h-4" /> connected</span>}</td>
                <td className="px-4 py-2 text-right">
                  {e.isolated
                    ? <button type="button" className="cyber-btn-secondary text-xs" onClick={() => act.mutate({ id: e.id, kind: 'release' })}>Release</button>
                    : <button type="button" className="cyber-btn-danger text-xs" onClick={() => act.mutate({ id: e.id, kind: 'isolate' })}>Isolate</button>}
                </td>
              </tr>
            ))}
            {!fleet.data?.length && <tr><td colSpan={6} className="px-4 py-6 text-center text-cyber-muted">No agents enrolled yet.</td></tr>}
          </tbody>
        </table>
      </div>

      <section className="space-y-3">
        <h2 className="text-lg font-semibold text-cyber-text flex items-center gap-2"><FlaskConical className="w-5 h-5 text-cyber-accent" /> Purple team</h2>
        <p className="text-sm text-cyber-muted max-w-3xl">
          Run a real, benign ATT&CK technique on a lab host (agents started with <code>--allow-atomic</code>) and see whether the
          detection fires. A pass proves the whole chain: telemetry, parsing, the rule and the alert.
        </p>
        <div className="cyber-card p-4 flex flex-wrap items-end gap-3">
          <label className="text-xs text-cyber-muted">Lab host
            <select className="cyber-select block mt-1 text-sm" value={target} onChange={(e) => setTarget(e.target.value)}>
              <option value="">Choose…</option>
              {labHosts.map((e) => <option key={e.id} value={e.id}>{e.hostname}</option>)}
            </select>
          </label>
          <label className="text-xs text-cyber-muted">Technique
            <select className="cyber-select block mt-1 text-sm" value={testId} onChange={(e) => setTestId(e.target.value)}>
              <option value="">Choose…</option>
              {Object.entries(catalog.data ?? {}).map(([id, t]) => <option key={id} value={id}>{t.technique} · {t.name}</option>)}
            </select>
          </label>
          <button type="button" className="cyber-btn-primary text-sm flex items-center gap-1.5" disabled={!target || !testId || run.isPending}
                  onClick={() => run.mutate()}><Play className="w-4 h-4" /> Run test</button>
          <span className="text-xs text-cyber-muted ml-auto">
            Live-validated: {[...tested.values()].filter((s) => s === 'detected').length} / {Object.keys(catalog.data ?? {}).length} techniques
          </span>
        </div>
        <div className="cyber-card overflow-x-auto">
          <table className="w-full text-sm">
            <thead><tr className="text-left text-xs text-cyber-muted border-b border-cyber-border">
              <th className="px-4 py-2">When</th><th className="px-4 py-2">Host</th><th className="px-4 py-2">Technique</th>
              <th className="px-4 py-2">Expected detection</th><th className="px-4 py-2">Result</th>
            </tr></thead>
            <tbody>
              {(runs.data ?? []).map((r) => (
                <tr key={r.id} className="border-b border-cyber-border/50">
                  <td className="px-4 py-2 text-cyber-muted">{ago(r.created_at)}</td>
                  <td className="px-4 py-2 text-cyber-text">{r.hostname}</td>
                  <td className="px-4 py-2 text-cyber-text font-mono">{r.technique}</td>
                  <td className="px-4 py-2 text-cyber-muted font-mono text-xs">{r.expected_rules.join(', ')}</td>
                  <td className={`px-4 py-2 font-medium ${STATUS_STYLE[r.status] ?? ''}`}>
                    {r.status}{r.details?.time_to_detect_seconds != null && ` in ${r.details.time_to_detect_seconds}s`}
                    {r.status === 'failed' && r.details?.agent_output && <span className="block text-xs text-cyber-muted font-normal">{r.details.agent_output.slice(0, 120)}</span>}
                  </td>
                </tr>
              ))}
              {!runs.data?.length && <tr><td colSpan={5} className="px-4 py-6 text-center text-cyber-muted">No validation runs yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
