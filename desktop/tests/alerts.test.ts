import { describe, expect, it } from "vitest";

import {
  alertNotifications,
  AlertSummary,
  badgeCount,
  proposalNotifications,
  ProposalSummary,
  SeenSet,
  throttle,
  trayTooltip,
} from "../src/main/alerts";

const alert = (id: string, severity = "high", status = "open"): AlertSummary => ({
  id, title: `Alert ${id}`, severity, status, mitre_technique: "T1110",
});

describe("SeenSet", () => {
  it("baselines on the first poll and reports only new ids afterwards", () => {
    const s = new SeenSet();
    expect(s.observe(["a", "b"])).toEqual([]);
    expect(s.isPrimed).toBe(true);
    expect(s.observe(["a", "b", "c"])).toEqual(["c"]);
    expect(s.observe(["c"])).toEqual([]);
  });

  it("is bounded and forgets the oldest ids", () => {
    const s = new SeenSet(3);
    s.observe(["a", "b", "c"]);
    s.observe(["d"]); // evicts a
    expect(s.observe(["a"])).toEqual(["a"]);
  });
});

describe("alertNotifications", () => {
  it("notifies only new high/critical open alerts and never on startup", () => {
    const seen = new SeenSet();
    expect(alertNotifications([alert("1", "critical")], seen)).toEqual([]); // baseline
    const out = alertNotifications([
      alert("1", "critical"), // already seen
      alert("2", "critical"),
      alert("3", "high"),
      alert("4", "medium"), // below threshold
      alert("5", "high", "resolved"), // closed
    ], seen);
    expect(out.map((n) => n.id)).toEqual(["2", "3"]);
    expect(out[0]).toMatchObject({ urgency: "critical", title: "CRITICAL alert", route: "/alerts?alert=2" });
    expect(out[1].urgency).toBe("normal");
    expect(out[0].body).toContain("T1110");
  });

  it("on the baseline poll, still notifies alerts created after watching started", () => {
    const seen = new SeenSet();
    const since = new Date("2026-01-15T12:00:00Z");
    const out = alertNotifications([
      { ...alert("old"), created_at: "2026-01-15T11:59:00Z" },
      { ...alert("new"), created_at: "2026-01-15T12:00:30Z" },
      { ...alert("unknown-time") },
    ], seen, since);
    expect(out.map((n) => n.id)).toEqual(["new"]);
    expect(alertNotifications([{ ...alert("new"), created_at: "2026-01-15T12:00:30Z" }], seen, since)).toEqual([]);
  });

  it("does not re-notify the same alert on later polls", () => {
    const seen = new SeenSet();
    alertNotifications([], seen);
    expect(alertNotifications([alert("9")], seen)).toHaveLength(1);
    expect(alertNotifications([alert("9")], seen)).toHaveLength(0);
  });
});

describe("proposalNotifications", () => {
  const p = (id: string, status = "pending_approval"): ProposalSummary => ({
    id, action: "block_ip", target: "203.0.113.9", requested_by: "agent:triage", status,
  });

  it("notifies new pending proposals only", () => {
    const seen = new SeenSet();
    proposalNotifications([p("a")], seen);
    const out = proposalNotifications([p("a"), p("b"), p("c", "executed")], seen);
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ id: "b", route: "/agent", urgency: "critical" });
    expect(out[0].body).toBe("Block IP: 203.0.113.9 — proposed by agent:triage");
  });
});

describe("throttle", () => {
  it("collapses bursts into a summary", () => {
    const seen = new SeenSet();
    alertNotifications([], seen);
    const many = alertNotifications(Array.from({ length: 10 }, (_, i) => alert(String(i))), seen);
    const shown = throttle(many, 3);
    expect(shown).toHaveLength(3);
    expect(shown[2].title).toBe("8 more new alerts");
    expect(throttle(many.slice(0, 2), 3)).toHaveLength(2);
  });
});

describe("tray state", () => {
  const base = { connected: true, signedIn: true, openAlerts: 4, pendingApprovals: 1, paused: false };
  it("summarises state for the tooltip and badge", () => {
    expect(trayTooltip(base, "prod")).toBe("SiemLess — 4 open alerts, 1 awaiting approval");
    expect(trayTooltip({ ...base, paused: true, pendingApprovals: 0, openAlerts: 1 }, "prod"))
      .toBe("SiemLess — 1 open alert, notifications paused");
    expect(trayTooltip({ ...base, signedIn: false }, "prod")).toBe("SiemLess — sign in to prod");
    expect(trayTooltip({ ...base, connected: false }, "prod")).toBe("SiemLess — cannot reach prod");
    expect(badgeCount(base)).toBe(5);
    expect(badgeCount({ ...base, signedIn: false })).toBe(0);
  });
});
