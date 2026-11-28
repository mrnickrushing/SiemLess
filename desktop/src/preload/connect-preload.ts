/**
 * Preload for the local connect screen only. Exposes four narrow calls; the
 * main process additionally checks that each call comes from connect.html.
 */
import { contextBridge, ipcRenderer } from "electron";

contextBridge.exposeInMainWorld("siemless", {
  listServers: () => ipcRenderer.invoke("servers:list"),
  testServer: (url: string) => ipcRenderer.invoke("servers:test", String(url)),
  connect: (url: string, pinFingerprint?: string, label?: string) =>
    ipcRenderer.invoke("servers:connect", String(url),
      typeof pinFingerprint === "string" ? pinFingerprint : null,
      typeof label === "string" ? label : null),
  removeServer: (url: string) => ipcRenderer.invoke("servers:remove", String(url)),
});
