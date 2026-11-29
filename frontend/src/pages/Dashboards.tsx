import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Bar, BarChart, CartesianGrid, Cell, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { LayoutGrid, Plus, Save, Trash2, CalendarClock, Play } from 'lucide-react';
import {
  createDashboard, createSchedule, dashboardData, deleteSchedule, listDashboards, listSchedules, runSchedule, saveDashboard,
  type DashboardDef, type Panel, type PanelData, type Viz,
} from '../api/dashboards';

const PALETTE = ['#2dd4aa', '#4a9eff', '#ffd700', '#ff8c00', '#ff3b3b', '#00bcd4', '#a78bfa', '#8892a4'];
const tooltipStyle = { background: '#1a1f2e', border: '1px solid #2a3148', color: '#e2e8f0' };

function keys(data: PanelData) {
  const cols = data.columns ?? Object.keys(data.rows?.[0] ?? {});
  const numeric = cols.filter((c) => (data.rows ?? []).some((r) => typeof r[c] === 'number'));
  const label = cols.find((c) => !numeric.includes(c)) ?? cols[0];
  return { cols, label, value: numeric[0] ?? cols[1] ?? cols[0] };
}

function PanelView({ panel, data }: { panel: Panel; data?: PanelData }) {
  if (!data) return <p className="text-xs text-cyber-muted">Loading…</p>;
  if (data.error) return <p className="text-xs text-cyber-danger">{data.error}</p>;
  const rows = data.rows ?? [];
  if (!rows.length) return <p className="text-xs text-cyber-muted">No results.</p>;
  const { cols, label, value } = keys(data);
  if (panel.viz === 'number') return <p className="text-4xl font-bold text-cyber-accent">{String(rows[0][value] ?? rows.length)}</p>;
  if (panel.viz === 'table') return (
    <div className="overflow-x-auto max-h-64"><table className="w-full text-xs">
      <thead><tr>{cols.map((c) => <th key={c} className="text-left text-cyber-muted px-2 py-1">{c}</th>)}</tr></thead>
      <tbody>{rows.slice(0, 50).map((r, i) => <tr key={i} className="border-t border-cyber-border/40">
        {cols.map((c) => <td key={c} className="px-2 py-1 text-cyber-text font-mono">{String(r[c] ?? '')}</td>)}</tr>)}</tbody>
    </table></div>);
  const chartRows = rows.slice(0, 60).map((r) => ({ ...r, [label]: String(r[label] ?? '') }));
  return (
    <ResponsiveContainer width="100%" height={220}>
      {panel.viz === 'pie' ? (
        <PieChart><Tooltip contentStyle={tooltipStyle} />
          <Pie data={chartRows} dataKey={value} nameKey={label} outerRadius={80} label={({ name }) => name}>
            {chartRows.map((_, i) => <Cell key={i} fill={PALETTE[i % PALETTE.length]} />)}
          </Pie></PieChart>
      ) : panel.viz === 'line' ? (
        <LineChart data={chartRows}><CartesianGrid strokeDasharray="3 3" stroke="#2a3148" />
          <XAxis dataKey={label} stroke="#8892a4" fontSize={10} /><YAxis stroke="#8892a4" fontSize={10} />
          <Tooltip contentStyle={tooltipStyle} />
          {cols.filter((c) => c !== label).slice(0, 6).map((c, i) =>
            <Line key={c} type="monotone" dataKey={c} stroke={PALETTE[i]} dot={false} strokeWidth={2} />)}
        </LineChart>
      ) : (
        <BarChart data={chartRows}><CartesianGrid strokeDasharray="3 3" stroke="#2a3148" />
          <XAxis dataKey={label} stroke="#8892a4" fontSize={10} /><YAxis stroke="#8892a4" fontSize={10} />
          <Tooltip contentStyle={tooltipStyle} /><Bar dataKey={value} fill="#2dd4aa" />
        </BarChart>
      )}
    </ResponsiveContainer>
  );
}

const EMPTY: Panel = { title: '', query: '', viz: 'table', width: 1, lookback: '-24h' };

export default function Dashboards() {
  const qc = useQueryClient();
  const dashboards = useQuery({ queryKey: ['dashboards'], queryFn: listDashboards });
  const [selected, setSelected] = useState<string | null>(null);
  const current: DashboardDef | undefined = useMemo(
    () => dashboards.data?.find((d) => d.id === selected) ?? dashboards.data?.[0], [dashboards.data, selected]);
  const data = useQuery({ queryKey: ['dashboard-data', current?.id], queryFn: () => dashboardData(current!.id),
    enabled: !!current, refetchInterval: 60000 });
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState<Panel[]>([]);
  const [panel, setPanel] = useState<Panel>(EMPTY);
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => { setDraft(current?.panels ?? []); }, [current]);

  const save = useMutation({
    mutationFn: () => saveDashboard(current!.id, { name: current!.name, description: current!.description, shared: current!.shared, panels: draft }),
    onSuccess: () => { setEditing(false); qc.invalidateQueries({ queryKey: ['dashboards'] }); qc.invalidateQueries({ queryKey: ['dashboard-data'] }); },
    onError: (e: Error) => setMsg(e.message),
  });
  const create = useMutation({
    mutationFn: () => createDashboard({ name: window.prompt('Dashboard name?') || 'New dashboard', description: null, shared: true, panels: [] }),
    onSuccess: (d) => { qc.invalidateQueries({ queryKey: ['dashboards'] }); setSelected(d.id); setEditing(true); },
  });

  const schedules = useQuery({ queryKey: ['schedules'], queryFn: listSchedules });
  const [sched, setSched] = useState({ name: '', query: '', mode: 'alert', interval_minutes: 60, comparator: 'gt', threshold: 0, severity: 'medium', recipients: '' });
  const addSched = useMutation({
    mutationFn: () => createSchedule({ ...sched, mode: sched.mode as 'alert' | 'report',
      recipients: sched.recipients.split(',').map((r) => r.trim()).filter(Boolean) }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['schedules'] }); setSched({ ...sched, name: '', query: '' }); setMsg('Scheduled search created.'); },
    onError: (e: Error) => setMsg(e.message),
  });
  const runIt = useMutation({ mutationFn: runSchedule, onSuccess: (r) => { setMsg(r.ok ? `Ran: ${r.rows} rows${r.triggered ? ', alert raised' : ''}.` : `Error: ${r.error}`); qc.invalidateQueries({ queryKey: ['schedules'] }); } });
  const delIt = useMutation({ mutationFn: deleteSchedule, onSuccess: () => qc.invalidateQueries({ queryKey: ['schedules'] }) });

  const shown = editing ? draft : current?.panels ?? [];
  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between gap-3 flex-wrap">
        <div>
          <h1 className="text-xl font-bold text-cyber-text flex items-center gap-2"><LayoutGrid className="w-5 h-5 text-cyber-accent" /> Dashboards</h1>
          <p className="text-sm text-cyber-muted mt-1">Every panel is a pipe query. Scheduled searches below turn any query into an alert or an emailed report.</p>
        </div>
        <div className="flex gap-2 items-center">
          <select className="cyber-select text-sm" value={current?.id ?? ''} onChange={(e) => { setSelected(e.target.value); setEditing(false); }} aria-label="Dashboard">
            {(dashboards.data ?? []).map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
          </select>
          {editing
            ? <button type="button" className="cyber-btn-primary text-sm flex items-center gap-1" onClick={() => save.mutate()}><Save className="w-4 h-4" /> Save</button>
            : <button type="button" className="cyber-btn-secondary text-sm" onClick={() => setEditing(true)} disabled={!current}>Edit</button>}
          <button type="button" className="cyber-btn-secondary text-sm flex items-center gap-1" onClick={() => create.mutate()}><Plus className="w-4 h-4" /> New</button>
        </div>
      </div>
      {msg && <div className="cyber-card px-4 py-2 text-sm text-cyber-text" role="status">{msg}</div>}

      {editing && (
        <div className="cyber-card p-4 grid grid-cols-1 md:grid-cols-6 gap-2 items-end">
          <input className="cyber-input text-sm md:col-span-1" placeholder="Title" value={panel.title} onChange={(e) => setPanel({ ...panel, title: e.target.value })} aria-label="Panel title" />
          <input className="cyber-input text-sm font-mono md:col-span-3" placeholder="action:failed | stats count() by source_ip" value={panel.query} onChange={(e) => setPanel({ ...panel, query: e.target.value })} aria-label="Panel query" />
          <select className="cyber-select text-sm" value={panel.viz} onChange={(e) => setPanel({ ...panel, viz: e.target.value as Viz })} aria-label="Visualization">
            {['table', 'bar', 'line', 'pie', 'number'].map((v) => <option key={v}>{v}</option>)}
          </select>
          <button type="button" className="cyber-btn-primary text-sm" disabled={!panel.title || !panel.query}
                  onClick={() => { setDraft([...draft, { ...panel, width: panel.viz === 'line' ? 3 : 1 }]); setPanel(EMPTY); }}>Add panel</button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {shown.map((p, i) => (
          <div key={p.id ?? i} className={`cyber-card p-4 ${p.width === 3 ? 'lg:col-span-3' : p.width === 2 ? 'lg:col-span-2' : ''}`}>
            <div className="flex justify-between items-center mb-2">
              <h2 className="text-sm font-semibold text-cyber-text">{p.title}</h2>
              {editing && <button type="button" aria-label={`Remove ${p.title}`} onClick={() => setDraft(draft.filter((_, j) => j !== i))}><Trash2 className="w-4 h-4 text-cyber-muted" /></button>}
            </div>
            {editing ? <code className="text-xs text-cyber-muted break-all">{p.query}</code> : <PanelView panel={p} data={p.id ? data.data?.[p.id] : undefined} />}
          </div>
        ))}
      </div>

      <section className="space-y-3">
        <h2 className="text-lg font-semibold text-cyber-text flex items-center gap-2"><CalendarClock className="w-5 h-5 text-cyber-accent" /> Scheduled searches</h2>
        <div className="cyber-card p-4 grid grid-cols-1 md:grid-cols-8 gap-2 items-end">
          <input className="cyber-input text-sm md:col-span-2" placeholder="Name" value={sched.name} onChange={(e) => setSched({ ...sched, name: e.target.value })} aria-label="Schedule name" />
          <input className="cyber-input text-sm font-mono md:col-span-3" placeholder="query" value={sched.query} onChange={(e) => setSched({ ...sched, query: e.target.value })} aria-label="Schedule query" />
          <select className="cyber-select text-sm" value={sched.mode} onChange={(e) => setSched({ ...sched, mode: e.target.value })} aria-label="Mode">
            <option value="alert">alert when rows &gt; N</option><option value="report">email report</option>
          </select>
          <input className="cyber-input text-sm" type="number" min={5} value={sched.interval_minutes} onChange={(e) => setSched({ ...sched, interval_minutes: Number(e.target.value) })} aria-label="Every (minutes)" />
          <button type="button" className="cyber-btn-primary text-sm" disabled={!sched.name || !sched.query} onClick={() => addSched.mutate()}>Schedule</button>
        </div>
        <div className="cyber-card overflow-x-auto"><table className="w-full text-sm">
          <thead><tr className="text-left text-xs text-cyber-muted border-b border-cyber-border">
            <th className="px-4 py-2">Name</th><th className="px-4 py-2">Mode</th><th className="px-4 py-2">Every</th>
            <th className="px-4 py-2">Last run</th><th className="px-4 py-2" /></tr></thead>
          <tbody>{(schedules.data ?? []).map((s) => (
            <tr key={s.id} className="border-b border-cyber-border/50">
              <td className="px-4 py-2 text-cyber-text">{s.name}<code className="block text-xs text-cyber-muted">{s.query}</code></td>
              <td className="px-4 py-2 text-cyber-muted">{s.mode === 'alert' ? `alert if rows ${s.comparator} ${s.threshold}` : `report → ${s.recipients.join(', ') || 'ALERT_EMAIL'}`}</td>
              <td className="px-4 py-2 text-cyber-muted">{s.interval_minutes} min</td>
              <td className="px-4 py-2 text-cyber-muted">{s.last_error ? <span className="text-cyber-danger">{s.last_error}</span> : s.last_run_at ? `${s.last_result_rows} rows` : 'never'}</td>
              <td className="px-4 py-2 text-right whitespace-nowrap">
                <button type="button" className="cyber-btn-secondary text-xs mr-2" onClick={() => runIt.mutate(s.id)} aria-label={`Run ${s.name} now`}><Play className="w-3 h-3 inline" /> Run</button>
                <button type="button" className="cyber-btn-secondary text-xs" onClick={() => delIt.mutate(s.id)} aria-label={`Delete ${s.name}`}><Trash2 className="w-3 h-3 inline" /></button>
              </td></tr>))}
            {!schedules.data?.length && <tr><td colSpan={5} className="px-4 py-6 text-center text-cyber-muted">No scheduled searches yet.</td></tr>}
          </tbody></table></div>
      </section>
    </div>
  );
}
