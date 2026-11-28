/**
 * Preload for the server's web UI. Deliberately tiny: the remote page learns
 * it runs in the desktop app and can ask to switch servers — nothing else.
 * No Node, no filesystem, no generic IPC.
 */
import { contextBridge, ipcRenderer } from "electron";

contextBridge.exposeInMainWorld("siemlessDesktop", {
  isDesktop: true,
  platform: process.platform,
  switchServer: () => ipcRenderer.send("app:switch-server"),
});
