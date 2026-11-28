/**
 * Pure alert-watching logic (no Electron imports, unit-tested).
 *
 * The main process polls the SiemLess API every 30 s. This module decides
 * which alerts and containment proposals are *new* and worth a desktop
 * notification, so a restart or a slow poll never re-notifies old items.
 */

export type Severity = "low" | "medium" | "high" | "critical" | string;

export interface AlertSummary {
  id: string;
  title: string;
  severity: Severity;
  status: string;
  created_at?: string;
  mitre_technique?: string | null;
}

export interface ProposalSummary {
  id: string;
  action: string;
  target: string;
  requested_by: string;
  status: string;
  expires_at?: string | null;
}

export interface NotificationItem {
  kind: "alert" | "proposal";
  id: string;
  title: string;
  body: string;
  urgency: "critical" | "normal";
  route: string; // path in the web UI to open on click
}

export const NOTIFY_SEVERITIES = new Set(["high", "critical"]);

/**
 * Remembers what has already been seen. The first poll only establishes a
 * baseline (no notification storm when the app starts with 40 open alerts).
 * Memory is bounded: only the most recent `capacity` ids are kept.
 */
export class SeenSet {
  private ids: string[] = [];
  private set = new Set<string>();
  private primed = false;

  constructor(private readonly capacity = 2000) {}

  get isPrimed(): boolean {
    return this.primed;
  }

  /** Returns the ids not seen before, then records all of them. */
  observe(ids: string[]): string[] {
    const fresh = ids.filter((id) => !this.set.has(id));
    for (const id of fresh) {
      this.set.add(id);
      this.ids.push(id);
    }
    while (this.ids.length > this.capacity) {
      const old = this.ids.shift();
      if (old !== undefined) this.set.delete(old);
    }
    const wasPrimed = this.primed;
    this.primed = true;
    return wasPrimed ? fresh : [];
  }
}

/**
 * New alerts worth a notification. On the baseline poll, alerts created after
 * `watchingSince` (when the app started watching, e.g. before the user signed
 * in) still count as new; older ones are treated as already known.
 */
export function alertNotifications(alerts: AlertSummary[], seen: SeenSet, watchingSince?: Date): NotificationItem[] {
  const baseline = !seen.isPrimed;
  const fresh = new Set(seen.observe(alerts.map((a) => a.id)));
  if (baseline && watchingSince) {
    for (const a of alerts) {
      const created = a.created_at ? Date.parse(a.created_at) : NaN;
      if (!Number.isNaN(created) && created >= watchingSince.getTime()) fresh.add(a.id);
    }
  }
  return alerts
    .filter((a) => fresh.has(a.id) && NOTIFY_SEVERITIES.has(String(a.severity).toLowerCase()))
    .filter((a) => a.status === "open" || a.status === "investigating")
    .map((a) => ({
      kind: "alert" as const,
      id: a.id,
      title: `${String(a.severity).toUpperCase()} alert`,
      body: a.mitre_technique ? `${a.title} (${a.mitre_technique})` : a.title,
      urgency: String(a.severity).toLowerCase() === "critical" ? "critical" as const : "normal" as const,
      route: `/alerts?alert=${encodeURIComponent(a.id)}`,
    }));
}

const ACTION_LABELS: Record<string, string> = {
  block_ip: "Block IP",
  disable_user: "Disable user",
  isolate_host: "Isolate host",
  revoke_sessions: "Revoke sessions",
};

export function proposalNotifications(proposals: ProposalSummary[], seen: SeenSet): NotificationItem[] {
  const pending = proposals.filter((p) => p.status === "pending_approval");
  const fresh = new Set(seen.observe(pending.map((p) => p.id)));
  return pending
    .filter((p) => fresh.has(p.id))
    .map((p) => ({
      kind: "proposal" as const,
      id: p.id,
      title: "Containment awaiting your approval",
      body: `${ACTION_LABELS[p.action] ?? p.action}: ${p.target} — proposed by ${p.requested_by}`,
      urgency: "critical" as const,
      route: "/agent",
    }));
}

/**
 * Collapse a burst into at most `max` notifications plus a summary line, so
 * a detection storm does not flood the OS notification centre.
 */
export function throttle(items: NotificationItem[], max = 3): NotificationItem[] {
  if (items.length <= max) return items;
  const shown = items.slice(0, max - 1);
  const rest = items.length - shown.length;
  return [
    ...shown,
    {
      kind: "alert",
      id: `summary-${items.map((i) => i.id).join(",").slice(0, 64)}`,
      title: `${rest} more new alerts`,
      body: "Open SiemLess to see the alert queue.",
      urgency: "normal",
      route: "/alerts",
    },
  ];
}

export interface TrayState {
  connected: boolean;
  signedIn: boolean;
  openAlerts: number;
  pendingApprovals: number;
  paused: boolean;
}

export function trayTooltip(s: TrayState, serverLabel: string): string {
  if (!s.connected) return `SiemLess — cannot reach ${serverLabel}`;
  if (!s.signedIn) return `SiemLess — sign in to ${serverLabel}`;
  const parts = [`${s.openAlerts} open alert${s.openAlerts === 1 ? "" : "s"}`];
  if (s.pendingApprovals) parts.push(`${s.pendingApprovals} awaiting approval`);
  if (s.paused) parts.push("notifications paused");
  return `SiemLess — ${parts.join(", ")}`;
}

/** Badge number shown on the taskbar/launcher: things that need a human. */
export function badgeCount(s: TrayState): number {
  if (!s.connected || !s.signedIn) return 0;
  return s.openAlerts + s.pendingApprovals;
}
