"use strict";

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("lesshellDesktop", {
  openModels: () => ipcRenderer.invoke("lesshell:open-models"),
  openLogs: () => ipcRenderer.invoke("lesshell:open-logs"),
  getShellInfo: () => ipcRenderer.invoke("lesshell:get-shell-info"),
  startGateway: () => ipcRenderer.invoke("lesshell:start-gateway"),
  getConfig: () => ipcRenderer.invoke("lesshell:get-config"),
  validateConfig: config => ipcRenderer.invoke("lesshell:validate-config", config),
  previewArgs: config => ipcRenderer.invoke("lesshell:preview-args", config),
  saveConfig: config => ipcRenderer.invoke("lesshell:save-config", config),
  chooseModelFolder: () => ipcRenderer.invoke("lesshell:choose-model-folder"),
  choosePython: () => ipcRenderer.invoke("lesshell:choose-python"),
  restartGateway: () => ipcRenderer.invoke("lesshell:restart-gateway"),
  getStatus: () => ipcRenderer.invoke("lesshell:get-status"),
  onGatewayStatus: callback => {
    const listener = (_event, status) => callback(status);
    ipcRenderer.on("lesshell:status", listener);
    return () => ipcRenderer.removeListener("lesshell:status", listener);
  },
  close: () => ipcRenderer.invoke("lesshell:close"),
  onStatus: callback => {
    const listener = (_event, status) => callback(status);
    ipcRenderer.on("lesshell:status", listener);
    return () => ipcRenderer.removeListener("lesshell:status", listener);
  },
});
