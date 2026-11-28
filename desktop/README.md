# SiemLess Desktop (Linux and Windows)

A native desktop client for a SiemLess server. It opens the server's own web
UI in a hardened Electron window and adds what a browser tab can't:

* **Tray icon** with the open-alert count, a red dot when something needs a
  human, and a menu: Open, Alert queue, Agent approvals, Pause notifications,
  Switch server, Quit. Closing the window keeps SiemLess running in the tray.
* **Desktop notifications** for new **high and critical alerts** and for new
  **containment proposals awaiting approval** from the AI triage agent.
  Clicking one focuses the app on that alert or on the approvals page. The
  first poll after start-up only records what's already open, so you aren't
  flooded; bursts collapse into one "N more new alerts" notification.
* **Taskbar badge**: overlay icon on Windows, launcher count on Linux desktops
  that support it (Unity/KDE).
* **Launch at login** (registry login item on Windows, XDG autostart entry on
  Linux), start minimised to tray, remembered window size and position,
  single instance, light/dark following the OS.
* **Keyboard menus**: `Ctrl+1…7` jump to Overview, Alerts, Hunt, ATT&CK,
  Agent approvals, Cases, Rules; `Ctrl+Shift+S` switches server;
  `Alt+←/→` back and forward.

![Connect screen](../docs/images/desktop-connect.png)
![SiemLess in the desktop app](../docs/images/desktop-app.png)

The app is a **client**. Run the server with Docker Compose
(`docker compose up -d` in the repo root), the Helm chart in `deploy/`, or
use a hosted instance, then point the app at it.

## Install

Download from the repository's GitHub Releases (tags `desktop-v*`) or the
"Desktop app" workflow artifacts:

| OS | File | Notes |
|----|------|-------|
| Windows 10/11 x64 | `SiemLess-Setup-<version>-x64.exe` | Per-user installer, Start menu + desktop shortcut |
| Windows 10/11 x64 | `SiemLess-Portable-<version>-x64.exe` | No install; settings in `%APPDATA%\SiemLess` |
| Linux x64 | `SiemLess-<version>-linux-x86_64.AppImage` | `chmod +x` and run; any distro |
| Debian / Ubuntu | `SiemLess-<version>-linux-amd64.deb` | `sudo apt install ./SiemLess-*.deb` |
| Fedora / RHEL | `SiemLess-<version>-linux-x86_64.rpm` | `sudo dnf install ./SiemLess-*.rpm` |

Builds are unsigned, so Windows SmartScreen will warn the first time. Set
`CSC_LINK` / `CSC_KEY_PASSWORD` secrets in the workflow to sign them.

## Security model

The window renders a remote site, so it is locked down:

| Control | Setting |
|---------|---------|
| Process isolation | `sandbox: true` on every window plus `app.enableSandbox()`, `contextIsolation: true`, `nodeIntegration: false` (also in workers), no `<webview>` |
| Bridge to the page | The server's page gets exactly `window.siemlessDesktop = {isDesktop, platform, switchServer()}`. No Node, filesystem or generic IPC |
| Server management IPC | Lives only in the separate local connect window. The main process rejects calls that don't come from `connect.html` |
| Navigation | Locked to the configured server origin (scheme, host and port must match). Other `http(s)`/`mailto` links open in the OS browser; `file:`, `javascript:`, `data:` and custom schemes are refused. New windows are always denied |
| Permissions | Everything is denied except notifications, and only for the server's origin (camera, mic, geolocation, clipboard read, USB/HID/serial: all denied) |
| CSP | The connect screen has a strict CSP (`default-src 'none'`). The server UI gets a fallback CSP when the server sends none (`script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`…) |
| TLS | Normal Chromium certificate verification. A self-signed or private-CA server can be trusted **only** by pinning its exact certificate: the connect screen shows the SHA-256 fingerprint, and you must tick "I have verified this fingerprint". The pin applies to that hostname and that certificate only; it is removed with the server entry |
| Settings file | `config.json` in the user-data folder, written atomically with mode `0600`. It holds server URLs, pins and window state only — never passwords or tokens (the session is the server's httpOnly cookie in Chromium's cookie store) |
| Updates | Off by default. If `SIEMLESS_UPDATE_FEED` (or `updateFeedUrl` in settings) points to an HTTPS JSON feed `{version, url, notes}`, the app tells you about newer versions and opens the release page in your browser. It never downloads or runs code itself |
| DevTools | Not in the menu of packaged builds |

## Develop

```bash
cd desktop
npm ci
npm test            # vitest: URL validation, navigation allowlist, permissions,
                    # cert pins, alert diffing/dedupe, settings parsing, update feed
npm start           # build + run against any SiemLess server
npm run dist:linux  # AppImage + deb + rpm in release/
npm run dist:win    # NSIS installer + portable exe (run on Windows)
npm run icons       # regenerate icons from build/icon.svg (Playwright + ImageMagick)
```

Running as root (some containers) needs `npm start -- --no-sandbox`.
Chromium refuses to run as root otherwise, and the app honours an explicit
`--no-sandbox` instead of crashing.

CI (`.github/workflows/desktop.yml`) typechecks, tests and builds on
`ubuntu-latest` and `windows-latest`. Pushing a `desktop-v*` tag attaches the
installers and a `SHA256SUMS.txt` to a GitHub Release.

## Layout

```
src/main/main.ts        app lifecycle, windows, tray, notifications, menus, hardening
src/main/security.ts    URL normalisation, navigation/permission policy, cert pins, CSP (pure)
src/main/alerts.ts      new-alert detection, dedupe, throttling, tray text (pure)
src/main/config.ts      settings parsing and atomic persistence
src/main/updates.ts     opt-in update check (pure)
src/preload/*.ts        the two minimal bridges (connect screen / server UI)
src/renderer/connect.*  local connect screen
build/                  icon.svg and generated icons
```
