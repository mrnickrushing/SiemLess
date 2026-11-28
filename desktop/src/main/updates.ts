/**
 * Update check — OFF unless an update feed URL is configured.
 *
 * The feed is a plain JSON document served over HTTPS:
 *   {"version": "1.2.0", "url": "https://github.com/.../releases/tag/desktop-v1.2.0", "notes": "..."}
 * When a newer version is published the user is told and can open the
 * release page in their browser. Nothing is downloaded or executed by the
 * app itself, so a compromised feed cannot install code.
 */

export interface UpdateInfo {
  version: string;
  url: string;
  notes?: string;
}

/** Compare dotted numeric versions ("1.10.0" > "1.9.3"). Pre-release tags sort lower. */
export function compareVersions(a: string, b: string): number {
  const parse = (v: string) => {
    const [core, pre] = v.replace(/^v/, "").split("-", 2);
    return { nums: core.split(".").map((n) => parseInt(n, 10) || 0), pre: pre ?? "" };
  };
  const x = parse(a);
  const y = parse(b);
  for (let i = 0; i < Math.max(x.nums.length, y.nums.length); i++) {
    const d = (x.nums[i] ?? 0) - (y.nums[i] ?? 0);
    if (d !== 0) return d > 0 ? 1 : -1;
  }
  if (x.pre === y.pre) return 0;
  if (!x.pre) return 1;
  if (!y.pre) return -1;
  return x.pre > y.pre ? 1 : -1;
}

export function parseUpdateFeed(raw: unknown): UpdateInfo | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.version !== "string" || !/^v?\d+(\.\d+){0,3}(-[\w.]+)?$/.test(r.version)) return null;
  if (typeof r.url !== "string" || !/^https:\/\//.test(r.url)) return null;
  return { version: r.version, url: r.url, notes: typeof r.notes === "string" ? r.notes.slice(0, 2000) : undefined };
}

export async function checkForUpdate(
  feedUrl: string | null,
  currentVersion: string,
  fetchJson: (url: string) => Promise<unknown>,
): Promise<UpdateInfo | null> {
  if (!feedUrl) return null; // stubbed off by default
  const info = parseUpdateFeed(await fetchJson(feedUrl));
  if (!info) return null;
  return compareVersions(info.version, currentVersion) > 0 ? info : null;
}
