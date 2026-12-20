import React, { useMemo, useState } from 'react';
import { format, parseISO } from 'date-fns';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { AlertTriangle, ArrowDown, ArrowUp, BarChart3, Database, Download, Table2, Zap } from 'lucide-react';
import type { HuntError, HuntResult, HuntValue } from '../../api/hunt';

const SERIES_COLORS = ['#2dd4aa', '#60a5fa', '#f59e0b', '#f472b6', '#a78bfa', '#34d399', '#fb7185', '#facc15', '#38bdf8', '#c084fc', '#94a3b8'];
const TOOLTIP_STYLE = { background: '#1a1f2e', border: '1px solid #2a3148', borderRadius: '6px', color: '#e2e8f0', fontSize: 12 };
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/;

function display(v: HuntValue): string {
  if (v === null || v === undefined) return '';
  if (Array.isArray(v)) return v.map(display).join(', ');
  if (typeof v === 'object') return JSON.stringify(v);
  if (typeof v === 'string' && ISO_RE.test(v)) {
    try {
      return format(parseISO(v), 'yyyy-MM-dd HH:mm:ss');
    } catch {
      return v;
    }
  }
  return String(v);
}

function toCsv(result: HuntResult): string {
  const esc = (s: string) => (/[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
  const lines = [result.columns.map(esc).join(',')];
  for (const row of result.rows) lines.push(result.columns.map((c) => esc(display(row[c] ?? null))).join(','));
  return lines.join('\n');
}

/** Shows the query with a caret under the token the server rejected. */
export const HuntErrorView: React.FC<{ query: string; error: HuntError | null; message: string }> = ({
  query,
  error,
  message,
}) => (
  <div className="p-5">
    <div className="flex items-center gap-2 text-cyber-danger text-sm font-medium mb-3">
      <AlertTriangle className="w-4 h-4" />
      {message}
    </div>
    {error && (
      <pre className="text-xs font-mono bg-cyber-bg/60 border border-cyber-border rounded-sm p-3 overflow-x-auto">
        <span className="text-cyber-text">{query}</span>
        {'\n'}
        <span className="text-cyber-danger">
          {' '.repeat(Math.max(0, Math.min(error.position, query.length)))}
          {'^'.repeat(Math.max(1, Math.min(error.token.length || 1, 40)))}
        </span>
      </pre>
    )}
  </div>
);

const HuntChartView: React.FC<{ result: HuntResult }> = ({ result }) => {
  const chart = result.chart;
  const data = useMemo(() => {
    if (!chart) return [];
    return result.rows.slice(0, 200).map((row) => {
      const out: Record<string, string | number | null> = {};
      if (chart.type === 'timechart') {
        out._label = display(row._time ?? null).slice(5, 16);
      } else {
        out._label = chart.x ? display(row[chart.x] ?? null) : 'all';
      }
      for (const key of chart.type === 'timechart' ? chart.series ?? [] : chart.y ?? []) {
        const v = row[key];
        out[key] = typeof v === 'number' ? v : v === null || v === undefined ? null : Number(v);
      }
      return out;
    });
  }, [chart, result.rows]);

  if (!chart || data.length === 0) return null;
  const keys = (chart.type === 'timechart' ? chart.series : chart.y) ?? [];

  return (
    <div className="px-4 pt-4 pb-2 border-b border-cyber-border">
      <ResponsiveContainer width="100%" height={240}>
        {chart.type === 'timechart' ? (
          <LineChart data={data} margin={{ top: 5, right: 10, bottom: 5, left: -10 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="#2a3148" />
            <XAxis dataKey="_label" tick={{ fill: '#64748b', fontSize: 10 }} minTickGap={24} />
            <YAxis tick={{ fill: '#64748b', fontSize: 10 }} allowDecimals={false} />
            <Tooltip contentStyle={TOOLTIP_STYLE} />
            {keys.length > 1 && <Legend wrapperStyle={{ fontSize: 11 }} />}
            {keys.map((k, i) => (
              <Line key={k} type="monotone" dataKey={k} stroke={SERIES_COLORS[i % SERIES_COLORS.length]}
                strokeWidth={2} dot={false} isAnimationActive={false} />
            ))}
          </LineChart>
        ) : (
          <BarChart data={data} margin={{ top: 5, right: 10, bottom: 25, left: -10 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="#2a3148" />
            <XAxis dataKey="_label" tick={{ fill: '#64748b', fontSize: 10 }} interval={0} angle={-20}
              textAnchor="end" height={50} />
            <YAxis tick={{ fill: '#64748b', fontSize: 10 }} />
            <Tooltip contentStyle={TOOLTIP_STYLE} />
            {keys.length > 1 && <Legend wrapperStyle={{ fontSize: 11 }} />}
            {keys.map((k, i) => (
              <Bar key={k} dataKey={k} fill={SERIES_COLORS[i % SERIES_COLORS.length]} radius={[3, 3, 0, 0]}
                opacity={0.85} isAnimationActive={false} />
            ))}
          </BarChart>
        )}
      </ResponsiveContainer>
    </div>
  );
};

const HuntResults: React.FC<{ result: HuntResult; onPivot?: (field: string, value: string) => void }> = ({
  result,
  onPivot,
}) => {
  const [view, setView] = useState<'chart' | 'table'>(result.chart ? 'chart' : 'table');
  const [sort, setSort] = useState<{ col: string; desc: boolean } | null>(null);
  const s = result.stats;

  const rows = useMemo(() => {
    if (!sort) return result.rows;
    const copy = [...result.rows];
    copy.sort((a, b) => {
      const x = a[sort.col];
      const y = b[sort.col];
      if (x === y) return 0;
      if (x === null || x === undefined) return 1;
      if (y === null || y === undefined) return -1;
      const cmp = typeof x === 'number' && typeof y === 'number' ? x - y : display(x).localeCompare(display(y));
      return sort.desc ? -cmp : cmp;
    });
    return copy;
  }, [result.rows, sort]);

  const download = () => {
    const blob = new Blob([toCsv(result)], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'hunt-results.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3 border-b border-cyber-border text-xs text-cyber-muted">
        <span>
          <span className="text-cyber-text font-semibold">{s.returned.toLocaleString()}</span> rows
          {s.scanned !== null && (
            <> from <span className="text-cyber-text font-semibold">{s.scanned.toLocaleString()}</span> events</>
          )}
          {' '}in <span className="text-cyber-text">{s.elapsed_ms} ms</span>
        </span>
        <span
          className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded border ${
            s.compiled === 'sql'
              ? 'border-cyber-accent/40 text-cyber-accent bg-cyber-accent/5'
              : 'border-yellow-500/40 text-yellow-400 bg-yellow-500/5'
          }`}
          title={
            s.compiled === 'sql'
              ? `Executed in PostgreSQL (pushed down: ${s.pushed_down.join(', ') || 'filter'})`
              : 'Some stages ran in Python over at most 50,000 events'
          }
        >
          {s.compiled === 'sql' ? <Database className="w-3 h-3" /> : <Zap className="w-3 h-3" />}
          {s.compiled === 'sql' ? 'SQL' : 'hybrid'}
        </span>
        {s.truncated && (
          <span className="inline-flex items-center gap-1 text-yellow-400" title="Results hit a row limit; narrow the time range or filter">
            <AlertTriangle className="w-3 h-3" /> truncated
          </span>
        )}
        <div className="ml-auto flex items-center gap-1">
          {result.chart && (
            <>
              <button
                onClick={() => setView('chart')}
                className={`p-1.5 rounded-sm ${view === 'chart' ? 'bg-cyber-accent/10 text-cyber-accent' : 'hover:text-cyber-text'}`}
                title="Chart"
              >
                <BarChart3 className="w-4 h-4" />
              </button>
              <button
                onClick={() => setView('table')}
                className={`p-1.5 rounded-sm ${view === 'table' ? 'bg-cyber-accent/10 text-cyber-accent' : 'hover:text-cyber-text'}`}
                title="Table only"
              >
                <Table2 className="w-4 h-4" />
              </button>
            </>
          )}
          <button onClick={download} className="p-1.5 rounded-sm hover:text-cyber-text" title="Download CSV">
            <Download className="w-4 h-4" />
          </button>
        </div>
      </div>

      {view === 'chart' && <HuntChartView result={result} />}

      {rows.length === 0 ? (
        <p className="p-8 text-center text-sm text-cyber-muted">No rows. Loosen the filter or the where clause.</p>
      ) : (
        <div className="overflow-x-auto max-h-[60vh]">
          <table className="w-full text-xs">
            <thead className="sticky top-0 bg-cyber-card z-10">
              <tr className="border-b border-cyber-border">
                {result.columns.map((c) => (
                  <th
                    key={c}
                    onClick={() => setSort((cur) => (cur?.col === c ? { col: c, desc: !cur.desc } : { col: c, desc: true }))}
                    className="text-left px-4 py-2.5 font-medium text-cyber-muted uppercase tracking-wider whitespace-nowrap cursor-pointer hover:text-cyber-text select-none"
                  >
                    <span className="inline-flex items-center gap-1 font-mono normal-case">
                      {c}
                      {sort?.col === c && (sort.desc ? <ArrowDown className="w-3 h-3" /> : <ArrowUp className="w-3 h-3" />)}
                    </span>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-cyber-border/30">
              {rows.map((row, i) => (
                <tr key={i} className="hover:bg-cyber-border/20">
                  {result.columns.map((c) => {
                    const v = row[c] ?? null;
                    const text = display(v);
                    const pivotable = onPivot && text && typeof v !== 'object' && c !== '_time' && text.length < 200;
                    return (
                      <td key={c} className="px-4 py-2 font-mono text-cyber-text max-w-md">
                        {pivotable ? (
                          <button
                            onClick={() => onPivot!(c, text)}
                            className="truncate block max-w-full text-left hover:text-cyber-accent"
                            title={`Filter on ${c} = ${text}`}
                          >
                            {text}
                          </button>
                        ) : (
                          <span className="truncate block" title={text}>
                            {text || <span className="text-cyber-muted/40">—</span>}
                          </span>
                        )}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

export default HuntResults;
