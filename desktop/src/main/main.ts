/**
 * SiemLess desktop — Electron main process.
 *
 * The app is a hardened client for a SiemLess server: after the connect
 * screen it renders the server's own web UI (same origin, so the session
 * cookie just works) and adds native integration: tray, desktop
 * notifications for new high/critical alerts and containment approvals,
 * taskbar badge, launch at login and keyboard-driven menus.
 */
import * as fs from "fs";
import * as os from "os";
import * as path from "path";

import {
  app,
  BrowserWindow,
  dialog,
  ipcMain,
  IpcMainInvokeEvent,
  Menu,
  MenuItemConstructorOptions,
  nativeImage,
  nativeTheme,
  net,
  Notification,
  session,
  shell,
  Tray,
  WebContents,
} from "electron";

import {
  alertNotifications,
  AlertSummary,
  badgeCount,
  NotificationItem,
  proposalNotifications,
  ProposalSummary,
  SeenSet,
  throttle,
  trayTooltip,
  TrayState,
} from "./alerts";
import { ConfigStore, removeServer, upsertServer } from "./config";
import {
  classifyNavigation,
  FALLBACK_CSP,
  fingerprintToHex,
  isPermissionAllowed,
  isPinnedCertificate,
  isSameOrigin,
  normalizeServerUrl,
  pinKey,
  quoteDesktopExecArg,
  ServerUrlError,
} from "./security";
import { checkForUpdate } from "./updates";

const POLL_INTERVAL_MS = 30_000;
const ASSETS = path.join(__dirname, "..", "assets");
const RENDERER = path.join(__dirname, "..", "renderer");
const startHidden = process.argv.includes("--hidden");

let store: ConfigStore;
let mainWindow: BrowserWindow | null = null;
let connectWindow: BrowserWindow | null = null;
let tray: Tray | null = null;
let pollTimer: NodeJS.Timeout | null = null;
let quitting = false;
let alertSeen = new SeenSet();
let proposalSeen = new SeenSet();
let watchingSince = new Date();
const trayState: TrayState = { connected: false, signedIn: false, openAlerts: 0, pendingApprovals: 0, paused: false };

/** Certificates that failed verification, captured so the connect screen can offer to pin them. */
const lastCertFailure = new Map<string, { fingerprint: string; subject: string; issuer: string; validExpiry: number }>();

// ---------------------------------------------------------------------------
// Single instance
// ---------------------------------------------------------------------------

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on("second-instance", () => showMainWindow());
}

app.setAppUserModelId("io.siemless.desktop"); // Windows notifications + taskbar grouping
// Sandbox every renderer process (must run before "ready"). An explicit
// --no-sandbox (e.g. CI containers running as root) is honoured; each window
// still sets sandbox: true, contextIsolation and no Node integration.
if (!app.commandLine.hasSwitch("no-sandbox")) app.enableSandbox();

function activeOrigin(): string | null {
  return store?.get().activeServer ?? null;
}

function serverLabel(): string {
  const origin = activeOrigin();
  const entry = store.get().servers.find((s) => s.url === origin);
  return entry?.label ?? origin ?? "no server";
}

// ---------------------------------------------------------------------------
// Security hardening, applied to every web contents and the default session
// ---------------------------------------------------------------------------

/**
 * TLS: normal Chromium verification; a certificate that fails is trusted only
 * if the user pinned exactly that certificate for that host.
 *
 * Chromium caches a failed verification per host for the life of a session
 * and won't consult this proc again, so servers are probed from a throwaway
 * in-memory session (see probeSession) — the app's real session only ever
 * talks to a host once it either verifies normally or is pinned.
 */
function installCertificateVerifier(ses: Electron.Session = session.defaultSession): void {
  ses.setCertificateVerifyProc((request, callback) => {
    if (request.verificationResult === "net::OK") return callback(-3);
    const fp = request.certificate.fingerprint;
    if (isPinnedCertificate(request.hostname, fp, store.get().pins)) return callback(0);
    lastCertFailure.set(request.hostname, {
      fingerprint: fp,
      subject: request.certificate.subjectName,
      issuer: request.certificate.issuerName,
      validExpiry: request.certificate.validExpiry,
    });
    return callback(-3);
  });
}

function hardenSession(): void {
  const ses = session.defaultSession;
  installCertificateVerifier();

  ses.setPermissionRequestHandler((wc, permission, callback, details) => {
    const origin = activeOrigin();
    callback(!!origin && isPermissionAllowed(permission, details.requestingUrl || wc.getURL(), origin));
  });
  ses.setPermissionCheckHandler((_wc, permission, requestingOrigin) => {
    const origin = activeOrigin();
    return !!origin && isPermissionAllowed(permission, requestingOrigin, origin);
  });

  // Fallback CSP for the server's HTML when it doesn't send its own.
  ses.webRequest.onHeadersReceived((details, callback) => {
    const origin = activeOrigin();
    const headers = details.responseHeaders ?? {};
    const hasCsp = Object.keys(headers).some((k) => k.toLowerCase() === "content-security-policy");
    if (origin && details.resourceType === "mainFrame" && isSameOrigin(details.url, origin) && !hasCsp) {
      headers["Content-Security-Policy"] = [FALLBACK_CSP];
    }
    callback({ responseHeaders: headers });
  });
}

function hardenWebContents(contents: WebContents): void {
  contents.on("will-attach-webview", (event) => event.preventDefault());

  const guard = (event: Electron.Event, url: string) => {
    if (url.startsWith("file://") && contents.getURL().startsWith("file://")) return; // connect screen
    const origin = activeOrigin();
    const decision = origin ? classifyNavigation(url, origin) : "deny";
    if (decision === "allow") return;
    event.preventDefault();
    if (decision === "external") void shell.openExternal(url);
  };
  contents.on("will-navigate", guard);
  contents.on("will-redirect", guard);

  contents.setWindowOpenHandler(({ url }) => {
    const origin = activeOrigin();
    const decision = origin ? classifyNavigation(url, origin) : "deny";
    if (decision === "external") void shell.openExternal(url);
    else if (decision === "allow") void contents.loadURL(url);
    return { action: "deny" };
  });
}

app.on("web-contents-created", (_event, contents) => hardenWebContents(contents));

const SECURE_PREFS = {
  contextIsolation: true,
  sandbox: true,
  nodeIntegration: false,
  nodeIntegrationInWorker: false,
  webSecurity: true,
  allowRunningInsecureContent: false,
  experimentalFeatures: false,
  spellcheck: true,
} as const;

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

function iconPath(name = "icon.png"): string {
  return path.join(ASSETS, name);
}

function createMainWindow(): BrowserWindow {
  const { bounds } = store.get();
  const win = new BrowserWindow({
    x: bounds.x,
    y: bounds.y,
    width: bounds.width,
    height: bounds.height,
    minWidth: 960,
    minHeight: 600,
    show: false,
    title: "SiemLess",
    icon: iconPath(),
    backgroundColor: nativeTheme.shouldUseDarkColors ? "#0f1117" : "#f8fafc",
    autoHideMenuBar: false,
    webPreferences: { ...SECURE_PREFS, preload: path.join(__dirname, "..", "preload", "app-preload.js") },
  });
  if (bounds.maximized) win.maximize();

  win.once("ready-to-show", () => {
    if (!(startHidden || store.get().startMinimized)) win.show();
  });

  const saveBounds = () => {
    if (win.isDestroyed() || win.isMinimized()) return;
    const maximized = win.isMaximized();
    const b = maximized ? store.get().bounds : win.getBounds();
    store.update((c) => ({ ...c, bounds: { ...b, maximized } }));
  };
  let boundsTimer: NodeJS.Timeout | null = null;
  const debounced = () => {
    if (boundsTimer) clearTimeout(boundsTimer);
    boundsTimer = setTimeout(saveBounds, 500);
  };
  win.on("resize", debounced);
  win.on("move", debounced);

  win.on("close", (event) => {
    saveBounds();
    if (!quitting && tray) {
      // Keep watching for alerts in the tray
      event.preventDefault();
      win.hide();
    }
  });
  win.on("closed", () => {
    mainWindow = null;
  });
  // Poll straight away after signing in instead of waiting for the next tick.
  win.webContents.on("did-navigate-in-page", (_e, url) => {
    const origin = activeOrigin();
    if (origin && !trayState.signedIn && isSameOrigin(url, origin) && !new URL(url).pathname.startsWith("/login")) {
      void pollOnce();
    }
  });
  win.on("page-title-updated", (event) => {
    event.preventDefault();
    win.setTitle(`SiemLess — ${serverLabel()}`);
  });
  return win;
}

function showConnectScreen(): void {
  stopPolling();
  mainWindow?.hide();
  if (connectWindow && !connectWindow.isDestroyed()) {
    connectWindow.focus();
    return;
  }
  // A separate small window with its own preload (the servers API), so the
  // server's web UI never gets access to the server-management IPC.
  const connectWin = new BrowserWindow({
    width: 560,
    height: 760,
    minHeight: 600,
    resizable: true,
    minimizable: true,
    maximizable: false,
    show: false,
    title: "Connect to SiemLess",
    icon: iconPath(),
    backgroundColor: nativeTheme.shouldUseDarkColors ? "#0f1117" : "#f8fafc",
    webPreferences: { ...SECURE_PREFS, preload: path.join(__dirname, "..", "preload", "connect-preload.js") },
  });
  connectWin.setMenuBarVisibility(false);
  connectWin.once("ready-to-show", () => connectWin.show());
  void connectWin.loadFile(path.join(RENDERER, "connect.html"));
  connectWin.on("closed", () => {
    connectWindow = null;
    if (!activeOrigin() && !quitting) quit(); // closed without connecting
  });
  connectWindow = connectWin;
}

function openServer(origin: string): void {
  if (!mainWindow) mainWindow = createMainWindow();
  alertSeen = new SeenSet();
  proposalSeen = new SeenSet();
  watchingSince = new Date();
  void mainWindow.loadURL(origin + "/");
  mainWindow.setTitle(`SiemLess — ${serverLabel()}`);
  if (!(startHidden || store.get().startMinimized)) mainWindow.show();
  connectWindow?.close();
  connectWindow = null;
  buildMenu();
  startPolling();
}

function showMainWindow(route?: string): void {
  if (!activeOrigin()) {
    if (connectWindow) connectWindow.focus();
    else showConnectScreen();
    return;
  }
  if (!mainWindow) {
    openServer(activeOrigin()!);
  }
  const win = mainWindow!;
  if (win.isMinimized()) win.restore();
  win.show();
  win.focus();
  if (route) navigate(route);
}

/** Client-side navigation inside the React app (no full reload). */
function navigate(route: string): void {
  const origin = activeOrigin();
  if (!mainWindow || !origin) return;
  const target = new URL(route, origin);
  if (!isSameOrigin(target.href, origin)) return;
  const current = mainWindow.webContents.getURL();
  if (!isSameOrigin(current, origin)) {
    void mainWindow.loadURL(target.href);
    return;
  }
  const js = `window.history.pushState({}, "", ${JSON.stringify(target.pathname + target.search)});`
    + `window.dispatchEvent(new PopStateEvent("popstate"));`;
  mainWindow.webContents.executeJavaScript(js).catch(() => void mainWindow?.loadURL(target.href));
}

// ---------------------------------------------------------------------------
// IPC for the connect screen (validated: only from our local file page)
// ---------------------------------------------------------------------------

function fromConnectScreen(event: IpcMainInvokeEvent): boolean {
  const url = event.senderFrame?.url ?? "";
  return url.startsWith("file://") && url.endsWith("/renderer/connect.html");
}

interface TestResult {
  ok: boolean;
  origin?: string;
  version?: string;
  error?: string;
  certificate?: { fingerprint: string; hex: string; subject: string; issuer: string; validUntil: string };
}

let probeCounter = 0;

/** A fresh, in-memory session for each connection test (no cookies, no cached TLS verdicts). */
function probeSession(): Electron.Session {
  const ses = session.fromPartition(`siemless-probe-${++probeCounter}`, { cache: false });
  installCertificateVerifier(ses);
  return ses;
}

async function testServer(input: string): Promise<TestResult> {
  let origin: string;
  try {
    origin = normalizeServerUrl(input);
  } catch (exc) {
    return { ok: false, error: exc instanceof ServerUrlError ? exc.message : "Invalid address" };
  }
  const host = pinKey(origin);
  lastCertFailure.delete(host);
  try {
    const resp = await probeSession().fetch(`${origin}/health`, { signal: AbortSignal.timeout(8000) });
    if (!resp.ok) return { ok: false, origin, error: `The server answered HTTP ${resp.status} on /health.` };
    const body = (await resp.json()) as { status?: string; version?: string };
    if (body.status !== "ok") return { ok: false, origin, error: "That server is not a SiemLess server." };
    return { ok: true, origin, version: body.version };
  } catch (exc) {
    const cert = lastCertFailure.get(host);
    if (cert && origin.startsWith("https:")) {
      return {
        ok: false,
        origin,
        error: "The server's certificate is not trusted by this computer.",
        certificate: {
          fingerprint: cert.fingerprint,
          hex: fingerprintToHex(cert.fingerprint),
          subject: cert.subject,
          issuer: cert.issuer,
          validUntil: new Date(cert.validExpiry * 1000).toISOString().slice(0, 10),
        },
      };
    }
    const msg = exc instanceof Error ? exc.message : String(exc);
    return { ok: false, origin, error: `Could not reach the server (${msg.replace(/^.*?net::/, "net::")}).` };
  }
}

function registerIpc(): void {
  ipcMain.handle("servers:list", (event) => {
    if (!fromConnectScreen(event)) throw new Error("forbidden");
    const c = store.get();
    return { servers: c.servers, active: c.activeServer, appVersion: app.getVersion() };
  });
  ipcMain.handle("servers:test", async (event, url: unknown) => {
    if (!fromConnectScreen(event) || typeof url !== "string") throw new Error("forbidden");
    return testServer(url);
  });
  ipcMain.handle("servers:connect", async (event, url: unknown, pinFingerprint: unknown, label: unknown) => {
    if (!fromConnectScreen(event) || typeof url !== "string") throw new Error("forbidden");
    const origin = normalizeServerUrl(url);
    if (typeof pinFingerprint === "string") {
      // The user explicitly confirmed this exact certificate on the connect screen.
      const failure = lastCertFailure.get(pinKey(origin));
      if (!failure || failure.fingerprint !== pinFingerprint) throw new Error("certificate changed; test again");
      store.update((c) => ({
        ...c,
        pins: [...c.pins.filter((p) => p.host !== pinKey(origin)), { host: pinKey(origin), fingerprint: pinFingerprint }],
      }));
    }
    const result = await testServer(origin);
    if (!result.ok) return result;
    store.update((c) => upsertServer(c, origin, result.version, typeof label === "string" ? label : undefined));
    openServer(origin);
    return result;
  });
  ipcMain.handle("servers:remove", (event, url: unknown) => {
    if (!fromConnectScreen(event) || typeof url !== "string") throw new Error("forbidden");
    store.update((c) => removeServer(c, url));
    return store.get().servers;
  });
  // From the app window's preload: open the connect screen to switch servers.
  ipcMain.on("app:switch-server", (event) => {
    const origin = activeOrigin();
    if (!origin || !isSameOrigin(event.senderFrame?.url ?? "", origin)) return;
    switchServer();
  });
}

function switchServer(): void {
  store.update((c) => ({ ...c, activeServer: null }));
  updateTray();
  showConnectScreen();
}

// ---------------------------------------------------------------------------
// Polling, notifications, badge, tray
// ---------------------------------------------------------------------------

async function apiGet<T>(origin: string, pathAndQuery: string): Promise<{ status: number; data?: T }> {
  const resp = await session.defaultSession.fetch(`${origin}/api/v1${pathAndQuery}`, {
    headers: { Accept: "application/json", "X-SiemLess-Client": `desktop/${app.getVersion()}` },
    signal: AbortSignal.timeout(15_000),
  });
  if (!resp.ok) return { status: resp.status };
  return { status: resp.status, data: (await resp.json()) as T };
}

async function pollOnce(): Promise<void> {
  const origin = activeOrigin();
  if (!origin) return;
  try {
    const alerts = await apiGet<{ items: AlertSummary[]; total: number }>(origin, "/alerts?status=open&page_size=50");
    trayState.connected = true;
    if (alerts.status === 401) {
      trayState.signedIn = false;
      updateTray();
      return;
    }
    trayState.signedIn = alerts.status === 200;
    const items = alerts.data?.items ?? [];
    trayState.openAlerts = alerts.data?.total ?? items.length;

    let proposals: ProposalSummary[] = [];
    const prop = await apiGet<ProposalSummary[]>(origin, "/agent/actions?status=pending_approval&limit=50");
    if (prop.status === 200 && Array.isArray(prop.data)) proposals = prop.data;
    trayState.pendingApprovals = proposals.length;

    const toShow = throttle([
      ...proposalNotifications(proposals, proposalSeen),
      ...alertNotifications(items, alertSeen, watchingSince),
    ]);
    if (!store.get().notificationsPaused) toShow.forEach(showNotification);
  } catch {
    trayState.connected = false;
  }
  updateTray();
}

function showNotification(item: NotificationItem): void {
  if (!Notification.isSupported()) return;
  const n = new Notification({
    title: item.title,
    body: item.body,
    icon: iconPath(),
    urgency: item.urgency,
    timeoutType: item.urgency === "critical" ? "never" : "default",
  });
  n.on("click", () => showMainWindow(item.route));
  n.show();
  if (item.urgency === "critical" && process.platform === "win32" && mainWindow && !mainWindow.isFocused()) {
    mainWindow.flashFrame(true);
  }
}

function startPolling(): void {
  stopPolling();
  void pollOnce();
  pollTimer = setInterval(() => void pollOnce(), POLL_INTERVAL_MS);
}

function stopPolling(): void {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = null;
}

function updateBadge(): void {
  const count = badgeCount(trayState);
  if (process.platform === "linux") {
    app.setBadgeCount(count); // Unity launcher / KDE task manager where supported
  } else if (process.platform === "win32" && mainWindow) {
    mainWindow.setOverlayIcon(count ? nativeImage.createFromPath(iconPath("badge.png")) : null,
      count ? `${count} items need attention` : "");
  }
}

function updateTray(): void {
  trayState.paused = store.get().notificationsPaused;
  if (tray) {
    tray.setToolTip(trayTooltip(trayState, serverLabel()));
    tray.setContextMenu(buildTrayMenu());
    const icon = badgeCount(trayState) ? "tray-alert.png" : "tray.png";
    tray.setImage(nativeImage.createFromPath(iconPath(icon)));
  }
  updateBadge();
}

function buildTrayMenu(): Menu {
  const c = store.get();
  const status = !trayState.connected ? "Server unreachable"
    : !trayState.signedIn ? "Signed out"
      : `${trayState.openAlerts} open alerts · ${trayState.pendingApprovals} awaiting approval`;
  return Menu.buildFromTemplate([
    { label: status, enabled: false },
    { type: "separator" },
    { label: "Open SiemLess", click: () => showMainWindow() },
    { label: "Alert queue", click: () => showMainWindow("/alerts") },
    { label: "Agent approvals", click: () => showMainWindow("/agent") },
    { type: "separator" },
    {
      label: "Pause notifications",
      type: "checkbox",
      checked: c.notificationsPaused,
      click: (item) => {
        store.update((cfg) => ({ ...cfg, notificationsPaused: item.checked }));
        updateTray();
        buildMenu();
      },
    },
    { label: "Switch server…", click: () => switchServer() },
    { type: "separator" },
    { label: "Quit SiemLess", click: () => quit() },
  ]);
}

function createTray(): void {
  try {
    tray = new Tray(nativeImage.createFromPath(iconPath("tray.png")));
    tray.on("click", () => showMainWindow());
    updateTray();
  } catch {
    tray = null; // no system tray available (some Linux desktops)
  }
}

// ---------------------------------------------------------------------------
// Launch at login
// ---------------------------------------------------------------------------

function linuxAutostartFile(): string {
  const base = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config");
  return path.join(base, "autostart", "siemless.desktop");
}

function setLaunchAtLogin(enabled: boolean): void {
  if (process.platform === "win32" || process.platform === "darwin") {
    app.setLoginItemSettings({ openAtLogin: enabled, args: ["--hidden"] });
  } else {
    const file = linuxAutostartFile();
    if (enabled) {
      const exec = process.env.APPIMAGE || process.execPath;
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, [
        "[Desktop Entry]",
        "Type=Application",
        "Name=SiemLess",
        "Comment=SiemLess SIEM desktop client",
        `Exec=${quoteDesktopExecArg(exec)} --hidden`,
        "Icon=siemless",
        "X-GNOME-Autostart-enabled=true",
        "",
      ].join("\n"));
    } else if (fs.existsSync(file)) {
      fs.unlinkSync(file);
    }
  }
  store.update((c) => ({ ...c, launchAtLogin: enabled }));
}

// ---------------------------------------------------------------------------
// Application menu
// ---------------------------------------------------------------------------

function buildMenu(): void {
  const c = store.get();
  const go = (label: string, route: string, accelerator: string): MenuItemConstructorOptions => ({
    label, accelerator, enabled: !!activeOrigin(), click: () => showMainWindow(route),
  });
  const template: MenuItemConstructorOptions[] = [
    {
      label: "&File",
      submenu: [
        { label: "Switch Server…", accelerator: "CmdOrCtrl+Shift+S", click: () => switchServer() },
        { type: "separator" },
        {
          label: "Launch at Login", type: "checkbox", checked: c.launchAtLogin,
          click: (item) => setLaunchAtLogin(item.checked),
        },
        {
          label: "Start Minimised to Tray", type: "checkbox", checked: c.startMinimized,
          click: (item) => store.update((cfg) => ({ ...cfg, startMinimized: item.checked })),
        },
        {
          label: "Pause Notifications", type: "checkbox", checked: c.notificationsPaused,
          click: (item) => {
            store.update((cfg) => ({ ...cfg, notificationsPaused: item.checked }));
            updateTray();
          },
        },
        { type: "separator" },
        { label: "Close Window", accelerator: "CmdOrCtrl+W", role: "close" },
        { label: "Quit", accelerator: "CmdOrCtrl+Q", click: () => quit() },
      ],
    },
    { label: "&Edit", role: "editMenu" },
    {
      label: "&Go",
      submenu: [
        go("Security Overview", "/", "CmdOrCtrl+1"),
        go("Alert Queue", "/alerts", "CmdOrCtrl+2"),
        go("Hunt Search", "/search", "CmdOrCtrl+3"),
        go("ATT&&CK Coverage", "/mitre", "CmdOrCtrl+4"),
        go("Agent Approvals", "/agent", "CmdOrCtrl+5"),
        go("Cases", "/cases", "CmdOrCtrl+6"),
        go("Detection Rules", "/rules", "CmdOrCtrl+7"),
        { type: "separator" },
        { label: "Back", accelerator: "Alt+Left", click: () => mainWindow?.webContents.navigationHistory.goBack() },
        { label: "Forward", accelerator: "Alt+Right", click: () => mainWindow?.webContents.navigationHistory.goForward() },
      ],
    },
    {
      label: "&View",
      submenu: [
        { role: "reload" },
        { role: "resetZoom" },
        { role: "zoomIn" },
        { role: "zoomOut" },
        { type: "separator" },
        { role: "togglefullscreen" },
        ...(app.isPackaged ? [] : [{ role: "toggleDevTools" } as MenuItemConstructorOptions]),
      ],
    },
    {
      label: "&Help",
      submenu: [
        { label: "SiemLess on GitHub", click: () => void shell.openExternal("https://github.com/mrnickrushing/SiemLess") },
        {
          label: "About SiemLess",
          click: () => void dialog.showMessageBox({
            type: "info",
            title: "About SiemLess",
            message: `SiemLess Desktop ${app.getVersion()}`,
            detail: `Server: ${activeOrigin() ?? "not connected"}\nElectron ${process.versions.electron} · Chromium ${process.versions.chrome}`,
            icon: nativeImage.createFromPath(iconPath()),
          }),
        },
      ],
    },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

function quit(): void {
  quitting = true;
  app.quit();
}

app.on("before-quit", () => {
  quitting = true;
});

app.on("window-all-closed", () => {
  if (!tray) app.quit();
});

app.whenReady().then(async () => {
  nativeTheme.themeSource = "system";
  store = new ConfigStore(path.join(app.getPath("userData"), "config.json"));
  hardenSession();
  registerIpc();
  buildMenu();
  createTray();
  nativeTheme.on("updated", () => updateTray());

  const origin = activeOrigin();
  if (origin) openServer(origin);
  else showConnectScreen();

  const feed = process.env.SIEMLESS_UPDATE_FEED || store.get().updateFeedUrl;
  try {
    const update = await checkForUpdate(feed, app.getVersion(), async (u) => (await net.fetch(u)).json());
    if (update) {
      const { response } = await dialog.showMessageBox({
        type: "info",
        buttons: ["Open release page", "Later"],
        message: `SiemLess Desktop ${update.version} is available`,
        detail: update.notes ?? "",
      });
      if (response === 0) void shell.openExternal(update.url);
    }
  } catch {
    /* update check is best-effort */
  }
}).catch((err) => {
  dialog.showErrorBox("SiemLess failed to start", String(err));
  app.quit();
});
