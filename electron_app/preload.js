const { contextBridge, ipcRenderer } = require("electron");

function subscribe(channel, cb) {
  if (typeof cb !== "function") {
    return () => {};
  }
  const listener = (_event, payload) => cb(payload);
  ipcRenderer.on(channel, listener);
  return () => {
    ipcRenderer.removeListener(channel, listener);
  };
}

contextBridge.exposeInMainWorld("zkc", {
  platform: process.platform,
  setTheme: (theme) => ipcRenderer.invoke("ui:setTheme", theme),
  scanMachine: () => ipcRenderer.invoke("machine:scan"),
  startKeySearch: (req) => ipcRenderer.invoke("keySearch:start", req),
  cancelKeySearch: (accountId) => ipcRenderer.invoke("keySearch:cancel", accountId),
  pickBackupFile: () => ipcRenderer.invoke("dialog:pickBackupFile"),
  pickOutputDir: () => ipcRenderer.invoke("dialog:pickOutputDir"),
  pickExtractedDir: () => ipcRenderer.invoke("dialog:pickExtractedDir"),
  inspectBackupPath: (filePath) => ipcRenderer.invoke("backup:inspectPath", filePath),
  decryptBackup: (req) => ipcRenderer.invoke("backup:decrypt", req),
  analyzeBackupDir: (req) => ipcRenderer.invoke("analyzer:analyzeDir", req),
  queryBackupMessages: (req) => ipcRenderer.invoke("analyzer:queryMessages", req),
  previewExtractedFile: (req) => ipcRenderer.invoke("analyzer:previewFile", req),
  exportBackupData: (req) => ipcRenderer.invoke("analyzer:exportData", req),
  readCapturedDkeyFile: () => ipcRenderer.invoke("keySearch:readCapturedFile"),
  openPath: (targetPath) => ipcRenderer.invoke("shell:openPath", targetPath),
  onKeySearchStatus: (cb) => subscribe("keySearch:status", cb),
  onKeySearchLog: (cb) => subscribe("keySearch:log", cb),
  onKeySearchDone: (cb) => subscribe("keySearch:done", cb),
});
