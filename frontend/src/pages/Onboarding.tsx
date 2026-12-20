import React, { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { CheckCircle, Copy, Loader2, PlugZap, Send, KeyRound, Server, Monitor, Container, Radio, Cloud } from 'lucide-react';
import { createIngestToken, latestEventFrom, sendTestEvent } from '../api/onboarding';
import type { SecurityEvent } from '../types';

interface SourceDef {
  id: string;
  label: string;
  blurb: string;
  icon: React.ReactNode;
  logSource: string;
  file: string;
  install: string;
  config: (url: string, token: string) => string;
}

const ORIGIN = typeof window !== 'undefined' ? window.location.origin : 'https://siemless.example.com';

const SOURCES: SourceDef[] = [
  {
    id: 'vector',
    label: 'Linux host (Vector)',
    blurb: 'auth.log, syslog, nginx/apache access logs and auditd, batched over HTTPS with a disk buffer.',
    icon: <Server className="w-5 h-5" />,
    logSource: 'vector',
    file: 'deploy/shippers/vector.toml',
    install: 'curl --proto =https --tlsv1.2 -sSfL https://sh.vector.dev | bash',
    config: (url, token) => `# /etc/vector/vector.toml
[sources.host_logs]
type = "file"
include = ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/audit/audit.log"]

[sinks.siemless]
type = "http"
inputs = ["host_logs"]
uri = "${url}/api/v1/ingest/lines?log_source=vector"
method = "post"
auth.strategy = "bearer"
auth.token = "${token}"
encoding.codec = "json"
framing.method = "newline_delimited"
batch.max_bytes = 4_000_000
buffer.type = "disk"
buffer.max_size = 1_073_741_824`,
  },
  {
    id: 'fluent-bit',
    label: 'Kubernetes / containers (Fluent Bit)',
    blurb: 'Container logs from every node plus host auth logs. Run as a DaemonSet.',
    icon: <Container className="w-5 h-5" />,
    logSource: 'fluent-bit',
    file: 'deploy/shippers/fluent-bit.yaml',
    install: 'helm upgrade --install fluent-bit fluent/fluent-bit -f fluent-bit-values.yaml',
    config: (url, token) => `pipeline:
  inputs:
    - name: tail
      path: /var/log/containers/*.log,/var/log/auth.log
      parser: cri
      tag: kube.*
  outputs:
    - name: http
      match: "*"
      host: ${url.replace(/^https?:\/\//, '')}
      port: 443
      tls: on
      uri: /api/v1/ingest/lines?log_source=fluent-bit
      format: json_lines
      json_date_key: false
      header: Authorization Bearer ${token}`,
  },
  {
    id: 'nxlog',
    label: 'Windows (NXLog)',
    blurb: 'Security, System and Sysmon event logs with named EventData fields (4624, 4625, 4688, 4720…).',
    icon: <Monitor className="w-5 h-5" />,
    logSource: 'nxlog',
    file: 'deploy/shippers/nxlog.conf',
    install: 'Install NXLog Community Edition, then replace C:\\Program Files\\nxlog\\conf\\nxlog.conf',
    config: (url, token) => `<Extension json>
    Module  xm_json
</Extension>
<Input eventlog>
    Module  im_msvistalog
    Exec    to_json();
</Input>
<Output siemless>
    Module      om_http
    URL         ${url}/api/v1/ingest/lines?log_source=nxlog
    ContentType text/plain
    AddHeader   Authorization: Bearer ${token}
    BatchMode   multiline
</Output>
<Route r>
    Path eventlog => siemless
</Route>`,
  },
  {
    id: 'syslog',
    label: 'Network devices & appliances (syslog)',
    blurb: 'Firewalls, switches and anything that speaks syslog, RFC 3164/5424 over UDP or TCP.',
    icon: <Radio className="w-5 h-5" />,
    logSource: 'syslog',
    file: 'deploy/shippers/rsyslog-siemless.conf',
    install: 'Point the device at your SiemLess host, port 5514 (or 6514 with TLS in front).',
    config: (url) => `# rsyslog relay: /etc/rsyslog.d/60-siemless.conf
*.* action(type="omfwd" target="${url.replace(/^https?:\/\//, '').replace(/:\d+$/, '')}" port="5514" protocol="tcp"
          queue.type="LinkedList" queue.filename="siemless_fwd" queue.saveOnShutdown="on"
          action.resumeRetryCount="-1")
# TLS: see deploy/shippers/rsyslog-siemless.conf`,
  },
];

const SAMPLE_LINE =
  'Jan 15 10:00:00 onboarding-test sshd[4242]: Failed password for invalid user admin from 203.0.113.77 port 51515 ssh2';

function CopyBlock({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="relative">
      <button
        type="button"
        onClick={() => { navigator.clipboard?.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 1500); }}
        className="absolute right-2 top-2 cyber-btn-secondary text-xs flex items-center gap-1"
        aria-label="Copy to clipboard"
      >
        <Copy className="w-3 h-3" /> {copied ? 'Copied' : 'Copy'}
      </button>
      <pre className="bg-cyber-bg border border-cyber-border rounded-sm p-3 pr-20 text-xs font-mono text-cyber-text overflow-x-auto whitespace-pre">{text}</pre>
    </div>
  );
}

function Step({ n, title, children, done }: { n: number; title: string; children: React.ReactNode; done?: boolean }) {
  return (
    <section className="cyber-card p-5 space-y-3">
      <h2 className="text-sm font-semibold text-cyber-text flex items-center gap-2">
        {done ? <CheckCircle className="w-4 h-4 text-cyber-success" /> : (
          <span className="w-5 h-5 rounded-full border border-cyber-accent text-cyber-accent text-xs flex items-center justify-center">{n}</span>
        )}
        {title}
      </h2>
      {children}
    </section>
  );
}

export default function Onboarding() {
  const [sourceId, setSourceId] = useState(SOURCES[0].id);
  const source = useMemo(() => SOURCES.find((s) => s.id === sourceId)!, [sourceId]);
  const [token, setToken] = useState<string | null>(null);
  const [tokenError, setTokenError] = useState<string | null>(null);
  const [minting, setMinting] = useState(false);
  const [first, setFirst] = useState<SecurityEvent | null>(null);
  const [waiting, setWaiting] = useState(false);
  const [testMsg, setTestMsg] = useState<string | null>(null);

  useEffect(() => { setFirst(null); setWaiting(false); }, [sourceId]);

  // Poll for the first event from the chosen source once the user is waiting for it.
  useEffect(() => {
    if (!waiting) return undefined;
    let cancelled = false;
    const since = Date.now() - 60_000;
    const tick = async () => {
      try {
        const ev = await latestEventFrom(source.logSource);
        if (!cancelled && ev && new Date(ev.received_at ?? ev.timestamp).getTime() >= since) {
          setFirst(ev);
          setWaiting(false);
        }
      } catch { /* keep polling */ }
    };
    tick();
    const t = setInterval(tick, 3000);
    return () => { cancelled = true; clearInterval(t); };
  }, [waiting, source.logSource]);

  const mint = async () => {
    setMinting(true);
    setTokenError(null);
    try {
      const t = await createIngestToken(`${source.label} shipper`);
      setToken(t.raw_token);
    } catch (e) {
      setTokenError(e instanceof Error ? e.message : 'Could not create a token (admin only).');
    } finally {
      setMinting(false);
    }
  };

  const test = async () => {
    setTestMsg(null);
    try {
      const r = await sendTestEvent(source.logSource, SAMPLE_LINE);
      setTestMsg(r.stored ? 'Test event accepted, waiting for it to appear…' : 'The test line was not stored.');
      setWaiting(true);
    } catch (e) {
      setTestMsg(e instanceof Error ? e.message : 'Test event failed.');
    }
  };

  const shownToken = token ?? '<INGEST_TOKEN>';

  return (
    <div className="space-y-5 max-w-4xl">
      <div>
        <h1 className="text-xl font-bold text-cyber-text flex items-center gap-2">
          <PlugZap className="w-5 h-5 text-cyber-accent" /> Add a data source
        </h1>
        <p className="text-sm text-cyber-muted mt-1">
          Pick what you are collecting from, get a config with a least-privilege ingest token already filled in,
          and watch for the first event. Every line goes through the same parsers and all detection rules.
          Cloud and identity APIs (CloudTrail, Okta, Entra ID) are pulled by <Link to="/connectors" className="text-cyber-accent underline">connectors</Link> instead.
        </p>
      </div>

      <Step n={1} title="What are you collecting from?">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3" role="radiogroup" aria-label="Data source">
          {SOURCES.map((s) => (
            <button
              key={s.id}
              type="button"
              role="radio"
              aria-checked={s.id === sourceId}
              onClick={() => setSourceId(s.id)}
              className={`text-left p-3 rounded border transition-colors ${s.id === sourceId
                ? 'border-cyber-accent bg-cyber-accent/10' : 'border-cyber-border hover:border-cyber-accent/50'}`}
            >
              <div className="flex items-center gap-2 text-sm font-medium text-cyber-text">{s.icon}{s.label}</div>
              <p className="text-xs text-cyber-muted mt-1">{s.blurb}</p>
            </button>
          ))}
          <Link to="/connectors" className="text-left p-3 rounded-sm border border-dashed border-cyber-border hover:border-cyber-accent/50">
            <div className="flex items-center gap-2 text-sm font-medium text-cyber-text"><Cloud className="w-5 h-5" />Cloud & identity APIs</div>
            <p className="text-xs text-cyber-muted mt-1">AWS CloudTrail, Okta System Log, Microsoft Entra ID sign-ins.</p>
          </Link>
        </div>
      </Step>

      {source.id !== 'syslog' && (
        <Step n={2} title="Create an ingest token" done={!!token}>
          <p className="text-xs text-cyber-muted">
            An <code>ingest</code>-scoped token can only send events (<code>POST /api/v1/ingest/*</code>). It cannot read
            data or change anything, so a compromised log shipper exposes nothing else.
          </p>
          {token ? (
            <p className="text-xs text-cyber-success">Token created and filled into the config below. It is shown only once; store it in your shipper's secret store.</p>
          ) : (
            <button type="button" onClick={mint} disabled={minting} className="cyber-btn-primary text-sm flex items-center gap-2">
              {minting ? <Loader2 className="w-4 h-4 animate-spin" /> : <KeyRound className="w-4 h-4" />} Create ingest token
            </button>
          )}
          {tokenError && <p className="text-xs text-cyber-warning">{tokenError} The config below uses a placeholder.</p>}
        </Step>
      )}

      <Step n={source.id === 'syslog' ? 2 : 3} title="Install and configure the shipper">
        <p className="text-xs text-cyber-muted">Install: <code className="text-cyber-text">{source.install}</code></p>
        <CopyBlock text={source.config(ORIGIN, shownToken)} />
        <p className="text-xs text-cyber-muted">
          Full production config with buffering and retries: <code>{source.file}</code> in the repository.
        </p>
      </Step>

      <Step n={source.id === 'syslog' ? 3 : 4} title="Confirm events are arriving" done={!!first}>
        {first ? (
          <div className="text-sm text-cyber-text space-y-1">
            <p className="text-cyber-success flex items-center gap-2"><CheckCircle className="w-4 h-4" /> First event received from <code>{source.logSource}</code>.</p>
            <p className="text-xs text-cyber-muted">
              Parsed as <code>{first.log_type}</code> · {first.category} · host {first.hostname ?? 'n/a'} · {first.message?.slice(0, 120)}
            </p>
            <Link to={`/events/${first.id}`} className="text-xs text-cyber-accent underline">Open the event</Link>
          </div>
        ) : (
          <div className="flex flex-wrap items-center gap-3">
            <button type="button" onClick={() => setWaiting(true)} disabled={waiting} className="cyber-btn-secondary text-sm flex items-center gap-2">
              {waiting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Radio className="w-4 h-4" />}
              {waiting ? `Waiting for events from ${source.logSource}…` : 'Watch for the first event'}
            </button>
            <button type="button" onClick={test} className="cyber-btn-secondary text-sm flex items-center gap-2">
              <Send className="w-4 h-4" /> Send a test event
            </button>
            {testMsg && <span className="text-xs text-cyber-muted">{testMsg}</span>}
          </div>
        )}
      </Step>
    </div>
  );
}
