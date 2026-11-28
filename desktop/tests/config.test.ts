import * as fs from "fs";
import * as os from "os";
import * as path from "path";

import { describe, expect, it } from "vitest";

import { ConfigStore, DEFAULT_CONFIG, parseConfig, removeServer, upsertServer } from "../src/main/config";
import { checkForUpdate, compareVersions, parseUpdateFeed } from "../src/main/updates";

const FP = "sha256/" + Buffer.alloc(32, 1).toString("base64");

describe("parseConfig", () => {
  it("returns defaults for garbage", () => {
    expect(parseConfig(null)).toEqual(DEFAULT_CONFIG);
    expect(parseConfig("nope")).toEqual(DEFAULT_CONFIG);
  });

  it("keeps valid entries and drops invalid ones", () => {
    const cfg = parseConfig({
      servers: [
        { url: "siem.example.com", label: "Prod" },
        { url: "https://siem.example.com/x" }, // duplicate after normalising
        { url: "javascript:alert(1)" },
        "junk",
      ],
      activeServer: "https://siem.example.com",
      pins: [{ host: "siem.lab", fingerprint: FP }, { host: "x", fingerprint: "md5/abc" }],
      bounds: { width: 100, height: 100 }, // too small → default
      notificationsPaused: "yes", // wrong type → default
      updateFeedUrl: "http://insecure.example/feed.json", // must be https
    });
    expect(cfg.servers).toEqual([{ url: "https://siem.example.com", label: "Prod", lastVersion: undefined, lastUsed: undefined }]);
    expect(cfg.activeServer).toBe("https://siem.example.com");
    expect(cfg.pins).toEqual([{ host: "siem.lab", fingerprint: FP }]);
    expect(cfg.bounds).toEqual(DEFAULT_CONFIG.bounds);
    expect(cfg.notificationsPaused).toBe(false);
    expect(cfg.updateFeedUrl).toBeNull();
  });

  it("drops an active server that is not in the list", () => {
    expect(parseConfig({ servers: [], activeServer: "https://x.example" }).activeServer).toBeNull();
  });
});

describe("server list", () => {
  it("upserts most-recent-first and removes with pins", () => {
    let c = upsertServer(DEFAULT_CONFIG, "a.example.com", "1.0.0");
    c = upsertServer(c, "b.example.com", "1.1.0", "Lab");
    c = upsertServer(c, "a.example.com", "1.2.0");
    expect(c.servers.map((s) => s.url)).toEqual(["https://a.example.com", "https://b.example.com"]);
    expect(c.servers[0].lastVersion).toBe("1.2.0");
    expect(c.servers[1].label).toBe("Lab");
    expect(c.activeServer).toBe("https://a.example.com");

    c = { ...c, pins: [{ host: "a.example.com", fingerprint: FP }] };
    c = removeServer(c, "https://a.example.com");
    expect(c.servers.map((s) => s.url)).toEqual(["https://b.example.com"]);
    expect(c.activeServer).toBeNull();
    expect(c.pins).toEqual([]);
  });
});

describe("ConfigStore", () => {
  it("persists atomically and survives a corrupted file", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "siemless-desktop-"));
    const file = path.join(dir, "config.json");
    const store = new ConfigStore(file);
    store.update((c) => upsertServer(c, "siem.example.com", "1.0.0"));
    expect(new ConfigStore(file).get().activeServer).toBe("https://siem.example.com");
    fs.writeFileSync(file, "{not json");
    expect(new ConfigStore(file).get()).toEqual(DEFAULT_CONFIG);
    fs.rmSync(dir, { recursive: true, force: true });
  });
});

describe("update check", () => {
  it("compares versions", () => {
    expect(compareVersions("1.10.0", "1.9.3")).toBe(1);
    expect(compareVersions("v1.0.0", "1.0")).toBe(0);
    expect(compareVersions("1.0.0-beta", "1.0.0")).toBe(-1);
  });

  it("validates the feed", () => {
    expect(parseUpdateFeed({ version: "1.2.0", url: "https://github.com/x" })).not.toBeNull();
    expect(parseUpdateFeed({ version: "1.2.0", url: "http://github.com/x" })).toBeNull();
    expect(parseUpdateFeed({ version: "latest", url: "https://x" })).toBeNull();
  });

  it("is off without a feed and reports only newer versions", async () => {
    let called = false;
    const fetchJson = async () => {
      called = true;
      return { version: "1.1.0", url: "https://example.com/release" };
    };
    expect(await checkForUpdate(null, "1.0.0", fetchJson)).toBeNull();
    expect(called).toBe(false);
    expect(await checkForUpdate("https://feed", "1.0.0", fetchJson)).toMatchObject({ version: "1.1.0" });
    expect(await checkForUpdate("https://feed", "1.1.0", fetchJson)).toBeNull();
  });
});
