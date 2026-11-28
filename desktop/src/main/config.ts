/**
 * Persistent settings, stored as JSON in the user-data directory
 * (~/.config/SiemLess on Linux, %APPDATA%\SiemLess on Windows).
 * Parsing is pure and tolerant so a corrupted file never bricks the app.
 */
import * as fs from "fs";
import * as path from "path";

import { CertPin, normalizeServerUrl } from "./security";

export interface ServerEntry {
  url: string; // origin, e.g. https://siem.example.com
  label: string;
  lastVersion?: string;
  lastUsed?: string; // ISO timestamp
}

export interface WindowBounds {
  x?: number;
  y?: number;
  width: number;
  height: number;
  maximized?: boolean;
}

export interface DesktopConfig {
  version: 1;
  servers: ServerEntry[];
  activeServer: string | null;
  pins: CertPin[];
  notificationsPaused: boolean;
  launchAtLogin: boolean;
  startMinimized: boolean;
  bounds: WindowBounds;
  updateFeedUrl: string | null;
}

export const DEFAULT_CONFIG: DesktopConfig = {
  version: 1,
  servers: [],
  activeServer: null,
  pins: [],
  notificationsPaused: false,
  launchAtLogin: false,
  startMinimized: false,
  bounds: { width: 1440, height: 900 },
  updateFeedUrl: null,
};

function asBool(v: unknown, fallback: boolean): boolean {
  return typeof v === "boolean" ? v : fallback;
}

/** Validate untrusted JSON into a DesktopConfig, dropping anything malformed. */
export function parseConfig(raw: unknown): DesktopConfig {
  const cfg: DesktopConfig = JSON.parse(JSON.stringify(DEFAULT_CONFIG));
  if (!raw || typeof raw !== "object") return cfg;
  const r = raw as Record<string, unknown>;

  if (Array.isArray(r.servers)) {
    const seen = new Set<string>();
    for (const s of r.servers) {
      if (!s || typeof s !== "object") continue;
      const e = s as Record<string, unknown>;
      try {
        const url = normalizeServerUrl(String(e.url ?? ""));
        if (seen.has(url)) continue;
        seen.add(url);
        cfg.servers.push({
          url,
          label: typeof e.label === "string" && e.label.trim() ? e.label.trim().slice(0, 80) : new URL(url).host,
          lastVersion: typeof e.lastVersion === "string" ? e.lastVersion.slice(0, 40) : undefined,
          lastUsed: typeof e.lastUsed === "string" ? e.lastUsed : undefined,
        });
      } catch {
        /* skip invalid entry */
      }
    }
  }
  if (typeof r.activeServer === "string" && cfg.servers.some((s) => s.url === r.activeServer)) {
    cfg.activeServer = r.activeServer;
  }
  if (Array.isArray(r.pins)) {
    cfg.pins = r.pins
      .filter((p): p is CertPin => !!p && typeof p === "object"
        && typeof (p as CertPin).host === "string"
        && typeof (p as CertPin).fingerprint === "string"
        && /^sha256\/[A-Za-z0-9+/=]{40,}$/.test((p as CertPin).fingerprint))
      .map((p) => ({ host: p.host, fingerprint: p.fingerprint }));
  }
  cfg.notificationsPaused = asBool(r.notificationsPaused, false);
  cfg.launchAtLogin = asBool(r.launchAtLogin, false);
  cfg.startMinimized = asBool(r.startMinimized, false);
  if (r.bounds && typeof r.bounds === "object") {
    const b = r.bounds as Record<string, unknown>;
    const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? Math.round(v) : undefined);
    const width = num(b.width);
    const height = num(b.height);
    if (width && height && width >= 640 && height >= 480) {
      cfg.bounds = { x: num(b.x), y: num(b.y), width, height, maximized: asBool(b.maximized, false) };
    }
  }
  if (typeof r.updateFeedUrl === "string" && /^https:\/\//.test(r.updateFeedUrl)) {
    cfg.updateFeedUrl = r.updateFeedUrl;
  }
  return cfg;
}

/** Add or refresh a server entry, most recently used first. */
export function upsertServer(cfg: DesktopConfig, url: string, version?: string, label?: string): DesktopConfig {
  const origin = normalizeServerUrl(url);
  const existing = cfg.servers.find((s) => s.url === origin);
  const entry: ServerEntry = {
    url: origin,
    label: label?.trim() || existing?.label || new URL(origin).host,
    lastVersion: version ?? existing?.lastVersion,
    lastUsed: new Date().toISOString(),
  };
  return {
    ...cfg,
    servers: [entry, ...cfg.servers.filter((s) => s.url !== origin)].slice(0, 20),
    activeServer: origin,
  };
}

export function removeServer(cfg: DesktopConfig, url: string): DesktopConfig {
  return {
    ...cfg,
    servers: cfg.servers.filter((s) => s.url !== url),
    activeServer: cfg.activeServer === url ? null : cfg.activeServer,
    pins: cfg.pins.filter((p) => {
      try {
        return p.host !== new URL(url).hostname;
      } catch {
        return true;
      }
    }),
  };
}

export class ConfigStore {
  private cfg: DesktopConfig;

  constructor(private readonly file: string) {
    this.cfg = ConfigStore.read(file);
  }

  static read(file: string): DesktopConfig {
    try {
      return parseConfig(JSON.parse(fs.readFileSync(file, "utf-8")));
    } catch {
      return parseConfig(null);
    }
  }

  get(): DesktopConfig {
    return this.cfg;
  }

  set(next: DesktopConfig): void {
    this.cfg = parseConfig(next);
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const tmp = `${this.file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.cfg, null, 2), { encoding: "utf-8", mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  update(fn: (c: DesktopConfig) => DesktopConfig): DesktopConfig {
    this.set(fn(this.cfg));
    return this.cfg;
  }
}
