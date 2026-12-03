'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('tunAPI', {
  getState: () => ipcRenderer.invoke('tun:getState'),
  getLogs: () => ipcRenderer.invoke('tun:getLogs'),
  clearLogs: () => ipcRenderer.invoke('tun:clearLogs'),
  getSettings: () => ipcRenderer.invoke('tun:getSettings'),
  saveSettings: (partial) => ipcRenderer.invoke('tun:saveSettings', partial),
  getPlatform: () => ipcRenderer.invoke('tun:getPlatform'),
  testProxy: (opts) => ipcRenderer.invoke('tun:testProxy', opts),
  start: (opts) => ipcRenderer.invoke('tun:start', opts),
  stop: () => ipcRenderer.invoke('tun:stop'),
  onState: (cb) => {
    const handler = (_event, state) => cb(state);
    ipcRenderer.on('tun:state', handler);
    return () => ipcRenderer.removeListener('tun:state', handler);
  },
  onLog: (cb) => {
    const handler = (_event, entry) => cb(entry);
    ipcRenderer.on('tun:log', handler);
    return () => ipcRenderer.removeListener('tun:log', handler);
  }
});
