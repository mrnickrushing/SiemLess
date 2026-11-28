import { describe, expect, it } from "vitest";

import {
  classifyNavigation,
  fingerprintToHex,
  isPermissionAllowed,
  isPinnedCertificate,
  isSameOrigin,
  normalizeServerUrl,
  pinKey,
  quoteDesktopExecArg,
  ServerUrlError,
} from "../src/main/security";

describe("normalizeServerUrl", () => {
  it.each([
    ["siem.example.com", "https://siem.example.com"],
    ["https://siem.example.com/api/docs?x=1", "https://siem.example.com"],
    ["localhost:8000", "http://localhost:8000"],
    ["192.168.1.20:8000/", "http://192.168.1.20:8000"],
    ["10.0.0.5", "http://10.0.0.5"],
    ["  HTTPS://SIEM.Example.com:8443  ", "https://siem.example.com:8443"],
    ["http://siem.internal:8000", "http://siem.internal:8000"],
  ])("%s → %s", (input, expected) => {
    expect(normalizeServerUrl(input)).toBe(expected);
  });

  it.each([
    "",
    "   ",
    "ftp://siem.example.com",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "https://admin:secret@siem.example.com",
    "https://",
  ])("rejects %j", (input) => {
    expect(() => normalizeServerUrl(input)).toThrow(ServerUrlError);
  });
});

describe("navigation allowlist", () => {
  const origin = "https://siem.example.com";

  it("allows same-origin navigation only", () => {
    expect(classifyNavigation("https://siem.example.com/alerts?x=1", origin)).toBe("allow");
    expect(isSameOrigin("https://siem.example.com:443/", origin)).toBe(true);
  });

  it("sends other web origins to the OS browser", () => {
    expect(classifyNavigation("https://attack.mitre.org/techniques/T1110/", origin)).toBe("external");
    expect(classifyNavigation("http://siem.example.com/", origin)).toBe("external"); // scheme differs
    expect(classifyNavigation("https://siem.example.com.evil.net/", origin)).toBe("external");
    expect(classifyNavigation("https://siem.example.com:8443/", origin)).toBe("external"); // port differs
    expect(classifyNavigation("mailto:soc@example.com", origin)).toBe("external");
  });

  it("denies dangerous schemes", () => {
    for (const u of ["file:///etc/passwd", "javascript:alert(1)", "data:text/html,<b>x</b>",
      "vbscript:x", "smb://host/share", "not a url"]) {
      expect(classifyNavigation(u, origin)).toBe("deny");
    }
  });
});

describe("permissions", () => {
  const origin = "https://siem.example.com";
  it("grants only notifications, only to the server", () => {
    expect(isPermissionAllowed("notifications", "https://siem.example.com/alerts", origin)).toBe(true);
    expect(isPermissionAllowed("notifications", "https://evil.example/", origin)).toBe(false);
    for (const p of ["media", "geolocation", "clipboard-read", "openExternal", "hid", "serial", "usb"]) {
      expect(isPermissionAllowed(p, "https://siem.example.com/", origin)).toBe(false);
    }
  });
});

describe("certificate pins", () => {
  const fp = "sha256/" + Buffer.alloc(32, 7).toString("base64");
  const pins = [{ host: "siem.lab", fingerprint: fp }];

  it("trusts only the pinned certificate for the pinned host", () => {
    expect(isPinnedCertificate("siem.lab", fp, pins)).toBe(true);
    expect(isPinnedCertificate("siem.lab", "sha256/" + Buffer.alloc(32, 8).toString("base64"), pins)).toBe(false);
    expect(isPinnedCertificate("other.lab", fp, pins)).toBe(false);
    expect(isPinnedCertificate("", fp, pins)).toBe(false);
  });

  it("keys pins by hostname and formats fingerprints for humans", () => {
    expect(pinKey("https://siem.lab:8443")).toBe("siem.lab");
    expect(fingerprintToHex(fp)).toBe(Array(32).fill("07").join(":"));
  });
});

describe("quoteDesktopExecArg", () => {
  it("quotes a plain AppImage path", () => {
    expect(quoteDesktopExecArg("/home/me/Apps/SiemLess.AppImage")).toBe('"/home/me/Apps/SiemLess.AppImage"');
  });

  it("escapes reserved characters per the Desktop Entry spec", () => {
    // " ` $ \ get a backslash, % is doubled, then every backslash is doubled again
    expect(quoteDesktopExecArg('/opt/a"b`c$d\\e%f')).toBe('"/opt/a\\\\"b\\\\`c\\\\$d\\\\\\\\e%%f"');
  });

  it("refuses paths that would inject a new key", () => {
    expect(() => quoteDesktopExecArg("/tmp/x\nExec=evil")).toThrow(/line break/);
  });
});
