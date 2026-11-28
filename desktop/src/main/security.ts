/**
 * Pure security helpers (no Electron imports, unit-tested).
 *
 * The desktop app only ever renders the configured SiemLess server's own UI.
 * Everything here decides what that window may navigate to, which links are
 * handed to the OS browser, and which TLS certificates are trusted.
 */

export class ServerUrlError extends Error {}

/**
 * Normalise what a user typed into the connect screen into an origin URL.
 * Accepts "siem.example.com", "http://10.0.0.5:8000/", "https://siem/api/docs".
 * Rejects credentials in the URL, non-http(s) schemes and empty hosts.
 */
export function normalizeServerUrl(input: string): string {
  let text = (input || "").trim();
  if (!text) throw new ServerUrlError("Enter the address of your SiemLess server.");
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    // Bare host: assume https unless it is clearly a local address
    const local = /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|\[::1\])/i.test(text);
    text = `${local ? "http" : "https"}://${text}`;
  }
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    throw new ServerUrlError("That doesn't look like a valid address.");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new ServerUrlError("Only http:// and https:// servers are supported.");
  }
  if (url.username || url.password) {
    throw new ServerUrlError("Don't put credentials in the address; you'll sign in on the next screen.");
  }
  if (!url.hostname) throw new ServerUrlError("The address has no host name.");
  return url.origin;
}

/** True when `target` is on exactly the same origin as the connected server. */
export function isSameOrigin(target: string, serverOrigin: string): boolean {
  try {
    return new URL(target).origin === new URL(serverOrigin).origin;
  } catch {
    return false;
  }
}

export type LinkDecision = "allow" | "external" | "deny";

/**
 * What to do when the app window tries to navigate or open a window.
 * Same-origin → allow in the app; http(s)/mailto elsewhere → OS browser;
 * anything else (file:, javascript:, custom schemes) → deny.
 */
export function classifyNavigation(target: string, serverOrigin: string): LinkDecision {
  if (isSameOrigin(target, serverOrigin)) return "allow";
  let url: URL;
  try {
    url = new URL(target);
  } catch {
    return "deny";
  }
  if (url.protocol === "https:" || url.protocol === "http:" || url.protocol === "mailto:") {
    return "external";
  }
  return "deny";
}

/** Only notifications are ever granted, and only to the server's own origin. */
export function isPermissionAllowed(permission: string, requestingUrl: string, serverOrigin: string): boolean {
  return permission === "notifications" && isSameOrigin(requestingUrl, serverOrigin);
}

export interface CertPin {
  host: string; // hostname the pin applies to (Chromium's verify callback has no port)
  fingerprint: string; // Chromium format: "sha256/<base64 of SHA-256 over the DER certificate>"
}

/** Key used for certificate pins: the server's hostname. */
export function pinKey(origin: string): string {
  return new URL(origin).hostname;
}

/**
 * Decide whether a certificate that failed normal verification may still be
 * trusted: only if the user pinned exactly this certificate for this host.
 * A pin never overrides a certificate that verifies normally, and never
 * applies to another host.
 */
export function isPinnedCertificate(hostname: string, fingerprint: string, pins: CertPin[]): boolean {
  if (!hostname || !fingerprint) return false;
  return pins.some((p) => p.host === hostname && p.fingerprint === fingerprint);
}

/** Format "sha256/<base64>" as colon-separated hex for showing to a human. */
export function fingerprintToHex(fingerprint: string): string {
  const b64 = fingerprint.replace(/^sha256\//, "");
  const bytes = Buffer.from(b64, "base64");
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0").toUpperCase()).join(":");
}

/**
 * Fallback Content-Security-Policy applied to the server's HTML responses
 * only when the server did not send one itself. It matches what the
 * SiemLess UI needs (bundled JS/CSS, Google Fonts, inline styles from React).
 */
export const FALLBACK_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' data: https://fonts.gstatic.com",
  "img-src 'self' data: blob: https:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
  "form-action 'self'",
].join("; ");

/**
 * Quote one argument for a freedesktop .desktop `Exec=` key.
 *
 * Desktop Entry spec: inside double quotes, `"`, `` ` ``, `$` and `\` must be
 * backslash-escaped; `%` must be doubled (it introduces field codes); and the
 * whole value is then subject to the general string escapes, so every
 * backslash is doubled again. Line breaks would start a new key, so they are
 * rejected outright.
 */
export function quoteDesktopExecArg(arg: string): string {
  if (/[\r\n\0]/.test(arg)) {
    throw new Error("path contains a line break or NUL; refusing to write an autostart entry");
  }
  const quoted = arg.replace(/[\\"`$]/g, (ch) => `\\${ch}`).replace(/%/g, "%%");
  return `"${quoted.replace(/\\/g, "\\\\")}"`;
}
