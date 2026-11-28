/*
 * Connect screen logic. Runs sandboxed with no Node access; talks to the main
 * process only through the four calls the connect preload exposes.
 * (Plain script — no imports — so it loads with a strict CSP.)
 */

interface ServerEntryView {
  url: string;
  label: string;
  lastVersion?: string;
  lastUsed?: string;
}

interface CertView {
  fingerprint: string;
  hex: string;
  subject: string;
  issuer: string;
  validUntil: string;
}

interface TestResultView {
  ok: boolean;
  origin?: string;
  version?: string;
  error?: string;
  certificate?: CertView;
}

interface ConnectApi {
  listServers(): Promise<{ servers: ServerEntryView[]; active: string | null; appVersion: string }>;
  testServer(url: string): Promise<TestResultView>;
  connect(url: string, pinFingerprint?: string, label?: string): Promise<TestResultView>;
  removeServer(url: string): Promise<ServerEntryView[]>;
}

(() => {
  const api = (window as unknown as { siemless: ConnectApi }).siemless;
  const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

  const form = $<HTMLFormElement>("connect-form");
  const urlInput = $<HTMLInputElement>("url");
  const labelInput = $<HTMLInputElement>("label");
  const status = $<HTMLDivElement>("status");
  const testBtn = $<HTMLButtonElement>("test");
  const connectBtn = $<HTMLButtonElement>("connect");
  const certBox = $<HTMLElement>("cert");
  const certConfirm = $<HTMLInputElement>("cert-confirm");
  let pendingCert: CertView | null = null;

  function setStatus(text: string, kind: "" | "ok" | "err" = ""): void {
    status.textContent = text;
    status.className = `status ${kind}`;
  }

  function busy(on: boolean): void {
    testBtn.disabled = on;
    connectBtn.disabled = on;
    urlInput.disabled = on;
  }

  function showCert(cert: CertView | undefined): void {
    pendingCert = cert ?? null;
    certBox.hidden = !cert;
    certConfirm.checked = false;
    if (!cert) return;
    $("cert-subject").textContent = cert.subject;
    $("cert-issuer").textContent = cert.issuer;
    $("cert-valid").textContent = cert.validUntil;
    $("cert-fp").textContent = cert.hex;
  }

  function report(r: TestResultView): void {
    if (r.ok) {
      setStatus(`✓ SiemLess ${r.version ?? ""} at ${r.origin}`, "ok");
      showCert(undefined);
    } else {
      setStatus(r.error ?? "Connection failed", "err");
      showCert(r.certificate);
    }
  }

  async function test(): Promise<void> {
    busy(true);
    setStatus("Checking…");
    try {
      report(await api.testServer(urlInput.value));
    } catch (e) {
      setStatus(String(e), "err");
    } finally {
      busy(false);
    }
  }

  async function connect(url: string, label?: string): Promise<void> {
    if (pendingCert && !certConfirm.checked) {
      setStatus("Confirm the certificate fingerprint first, or cancel.", "err");
      return;
    }
    busy(true);
    setStatus("Connecting…");
    try {
      const r = await api.connect(url, pendingCert && certConfirm.checked ? pendingCert.fingerprint : undefined, label);
      if (!r.ok) report(r);
    } catch (e) {
      setStatus(String(e).replace(/^Error: (Error invoking remote method '[^']+': )?(Error: )?/, ""), "err");
    } finally {
      busy(false);
    }
  }

  async function renderRecent(): Promise<void> {
    const { servers, appVersion } = await api.listServers();
    $("app-version").textContent = `SiemLess Desktop ${appVersion}`;
    const list = $<HTMLUListElement>("server-list");
    list.replaceChildren();
    $("recent").hidden = servers.length === 0;
    for (const s of servers) {
      const li = document.createElement("li");
      const meta = document.createElement("div");
      meta.className = "meta";
      const name = document.createElement("span");
      name.textContent = s.label;
      const url = document.createElement("span");
      url.className = "url";
      url.textContent = s.lastVersion ? `${s.url} · v${s.lastVersion}` : s.url;
      meta.append(name, url);

      const buttons = document.createElement("div");
      buttons.className = "buttons";
      const open = document.createElement("button");
      open.type = "button";
      open.className = "primary";
      open.textContent = "Open";
      open.addEventListener("click", () => {
        urlInput.value = s.url;
        void connect(s.url);
      });
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "secondary remove";
      remove.textContent = "Remove";
      remove.title = "Forget this server and any pinned certificate";
      remove.addEventListener("click", async () => {
        await api.removeServer(s.url);
        await renderRecent();
      });
      buttons.append(open, remove);
      li.append(meta, buttons);
      list.append(li);
    }
  }

  testBtn.addEventListener("click", () => void test());
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    void connect(urlInput.value, labelInput.value || undefined);
  });
  urlInput.addEventListener("input", () => {
    showCert(undefined);
    setStatus("");
  });

  void renderRecent();
})();
