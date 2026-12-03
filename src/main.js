'use strict';

const { app, BrowserWindow, ipcMain, Tray, Menu, nativeImage } = require('electron');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { execFile, spawn } = require('node:child_process');

const MAX_RECENT_PROXIES = 5;
const MAX_LOG_ENTRIES = 300;

let mainWindow = null;
let tray = null;
let isQuitting = false;

// Active session handles
let activeSession = null; // { port, token, child, sseReq, stopping, configFile }

const defaultSettings = {
  proxy: '',
  username: '',
  password: '',
  dns: '8.8.8.8, 1.1.1.1',
  mtu: 1500,
  enableIPv6: false,
  recentProxies: []
};

let tunnelState = {
  status: 'disconnected', // disconnected | connecting | connected
  proxy: '',
  resolvedIP: '',
  tunName: '',
  tunIP: '',
  mtu: 0,
  physicalIface: '',
  defaultGateway: '',
  dns: [],
  ipv6Enabled: false,
  connectedAt: 0,
  stats: {
    upRate: 0,
    downRate: 0,
    upTotal: 0,
    downTotal: 0,
    connections: 0
  },
  error: ''
};

let logBuffer = [];

// Enforce single instance so two instances never fight over OS routes.
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });
}

function getSettingsPath() {
  return path.join(app.getPath('userData'), 'settings.json');
}

function loadSettings() {
  try {
    const raw = fs.readFileSync(getSettingsPath(), 'utf8');
    const parsed = JSON.parse(raw);
    return {
      ...defaultSettings,
      ...parsed,
      recentProxies: Array.isArray(parsed.recentProxies) ? parsed.recentProxies.slice(0, MAX_RECENT_PROXIES) : []
    };
  } catch (_) {
    return { ...defaultSettings };
  }
}

function saveSettings(partial = {}) {
  const current = loadSettings();
  const next = {
    ...current,
    ...partial
  };
  if (typeof next.proxy === 'string') next.proxy = next.proxy.trim();
  if (typeof next.dns === 'string') next.dns = next.dns.trim();
  if (!Number.isFinite(Number(next.mtu)) || Number(next.mtu) < 576 || Number(next.mtu) > 65535) {
    next.mtu = 1500;
  } else {
    next.mtu = Math.floor(Number(next.mtu));
  }
  next.enableIPv6 = Boolean(next.enableIPv6);
  if (!Array.isArray(next.recentProxies)) {
    next.recentProxies = [];
  }

  const filePath = getSettingsPath();
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(next, null, 2), { mode: 0o600 });
  return next;
}

function recordRecentProxy(proxyAddr) {
  const clean = String(proxyAddr || '').trim();
  if (!clean) return;
  const s = loadSettings();
  const list = [clean, ...s.recentProxies.filter((x) => x !== clean)].slice(0, MAX_RECENT_PROXIES);
  saveSettings({ proxy: clean, recentProxies: list });
}

function resolveCoreBinary() {
  const binName = process.platform === 'win32' ? 'tun2socks-core.exe' : 'tun2socks-core';
  const candidates = [];
  if (app.isPackaged) {
    candidates.push(path.join(process.resourcesPath, 'bin', binName));
  }
  candidates.push(
    path.resolve(__dirname, '..', 'bin', binName),
    path.resolve(__dirname, '..', 'core', binName)
  );

  for (const p of candidates) {
    try {
      fs.accessSync(p, process.platform === 'win32' ? fs.constants.F_OK : fs.constants.X_OK);
      return p;
    } catch (_) {
      // try next candidate
    }
  }
  throw new Error(
    `未找到核心程序 ${binName}（已检查：${candidates.join(', ')}）。请先运行 npm run build:core 编译核心引擎。`
  );
}

function sendToRenderer(channel, payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, payload);
  }
}

function appendLog(line, ts = Date.now()) {
  const clean = String(line || '').trim();
  if (!clean) return;
  const entry = { ts, line: clean };
  logBuffer.push(entry);
  if (logBuffer.length > MAX_LOG_ENTRIES) {
    logBuffer = logBuffer.slice(-MAX_LOG_ENTRIES);
  }
  sendToRenderer('tun:log', entry);
}

function broadcastState() {
  sendToRenderer('tun:state', { ...tunnelState });
  updateTrayMenu();
}

function resetTunnelState(errorMsg = '') {
  tunnelState = {
    status: 'disconnected',
    proxy: tunnelState.proxy || '',
    resolvedIP: '',
    tunName: '',
    tunIP: '',
    mtu: 0,
    physicalIface: '',
    defaultGateway: '',
    dns: [],
    ipv6Enabled: false,
    connectedAt: 0,
    stats: {
      upRate: 0,
      downRate: 0,
      upTotal: 0,
      downTotal: 0,
      connections: 0
    },
    error: errorMsg
  };
  broadcastState();
}

function allocateLoopbackPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
  });
}

function isWindowsAdmin() {
  return new Promise((resolve) => {
    if (process.platform !== 'win32') {
      resolve(false);
      return;
    }
    execFile('net', ['session'], { windowsHide: true, timeout: 3000 }, (err) => {
      resolve(!err);
    });
  });
}

function hasLinuxNetAdmin(binPath) {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    return Promise.resolve(true);
  }
  return new Promise((resolve) => {
    execFile('getcap', [binPath], { timeout: 2000 }, (err, stdout) => {
      resolve(!err && String(stdout || '').includes('cap_net_admin'));
    });
  });
}

function singleQuotePosix(str) {
  return `'${String(str).replace(/'/g, "'\\''")}'`;
}

function escapeAppleScriptString(str) {
  return String(str).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function escapePSLiteral(str) {
  return String(str).replace(/'/g, "''");
}

function controlRequest(port, token, method, urlPath, timeoutMs = 4000) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: urlPath,
        method,
        headers: {
          'X-Control-Token': token
        },
        timeout: timeoutMs
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          if (res.statusCode >= 200 && res.statusCode < 300) {
            try {
              resolve(text ? JSON.parse(text) : {});
            } catch (_) {
              resolve({ raw: text });
            }
          } else {
            reject(new Error(`HTTP ${res.statusCode}: ${text.trim()}`));
          }
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy(new Error('control API timeout'));
    });
    req.end();
  });
}

async function waitForControlServer(session, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (session.stopping || session.aborted) {
      throw new Error(session.abortError || '启动已取消');
    }
    try {
      await controlRequest(session.port, session.token, 'GET', '/health', 800);
      return;
    } catch (_) {
      await new Promise((r) => setTimeout(r, 200));
    }
  }
  throw new Error('等待 tun2socks 核心启动超时，请检查管理员授权或日志');
}

function launchElevatedMacOS(bin, configPath) {
  return new Promise((resolve, reject) => {
    const shellCmd = `nohup ${singleQuotePosix(bin)} --config ${singleQuotePosix(configPath)} --delete-config </dev/null >/dev/null 2>&1 &`;
    const script = `do shell script "${escapeAppleScriptString(shellCmd)}" with administrator privileges`;
    execFile('osascript', ['-e', script], { timeout: 120000 }, (err, _stdout, stderr) => {
      if (err) {
        const msg = String(stderr || err.message || '').trim();
        if (msg.includes('-128') || /user cancel/i.test(msg)) {
          reject(new Error('已取消 macOS 管理员授权'));
        } else {
          reject(new Error(`macOS 提权启动失败: ${msg}`));
        }
        return;
      }
      resolve();
    });
  });
}

function launchElevatedWindows(bin, configPath) {
  return new Promise((resolve, reject) => {
    const workDir = path.dirname(bin);
    const psCmd =
      `Start-Process -FilePath '${escapePSLiteral(bin)}' ` +
      `-ArgumentList @('--config','${escapePSLiteral(configPath)}','--delete-config') ` +
      `-WorkingDirectory '${escapePSLiteral(workDir)}' ` +
      `-Verb RunAs -WindowStyle Hidden`;

    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', psCmd],
      { windowsHide: true, timeout: 120000 },
      (err, _stdout, stderr) => {
        if (err) {
          const msg = String(stderr || err.message || '').trim();
          if (/cancel|1223|取消/i.test(msg)) {
            reject(new Error('已取消 Windows 管理员授权 (UAC)'));
          } else {
            reject(new Error(`Windows 提权启动失败: ${msg}`));
          }
          return;
        }
        resolve();
      }
    );
  });
}

function handleCoreEvent(session, ev) {
  if (activeSession !== session) return;

  switch (ev.event) {
    case 'starting':
      if (tunnelState.status !== 'connected') {
        tunnelState.status = 'connecting';
        broadcastState();
      }
      break;
    case 'connected': {
      const info = ev.info || {};
      tunnelState = {
        ...tunnelState,
        status: 'connected',
        proxy: info.proxy || tunnelState.proxy,
        resolvedIP: info.resolved_ip || '',
        tunName: info.tun_name || '',
        tunIP: info.tun_ip || '198.18.0.1',
        mtu: info.mtu || 1500,
        physicalIface: info.physical_iface || '',
        defaultGateway: info.default_gateway || '',
        dns: Array.isArray(info.dns) ? info.dns : [],
        ipv6Enabled: Boolean(info.ipv6_enabled),
        connectedAt: ev.ts || Date.now(),
        error: ''
      };
      recordRecentProxy(session.rawProxy);
      appendLog(`全局流量已接管：${tunnelState.tunName} -> socks5://${tunnelState.proxy}`);
      broadcastState();
      break;
    }
    case 'stats': {
      const st = ev.stats || {};
      tunnelState.stats = {
        upRate: st.up_rate || 0,
        downRate: st.down_rate || 0,
        upTotal: st.up_total || 0,
        downTotal: st.down_total || 0,
        connections: st.connections || 0
      };
      broadcastState();
      break;
    }
    case 'log':
      appendLog(ev.message, ev.ts || Date.now());
      break;
    case 'error': {
      const errMsg = ev.message || 'tun2socks 运行出错';
      appendLog(`错误: ${errMsg}`, ev.ts || Date.now());
      session.lastError = errMsg;
      cleanupSessionObject(session);
      resetTunnelState(errMsg);
      break;
    }
    case 'stopped':
      appendLog('隧道已断开，系统路由已恢复');
      cleanupSessionObject(session);
      resetTunnelState('');
      break;
    default:
      break;
  }
}

function connectEventStream(session) {
  const req = http.request(
    {
      hostname: '127.0.0.1',
      port: session.port,
      path: '/events',
      method: 'GET',
      headers: {
        'X-Control-Token': session.token,
        Accept: 'text/event-stream'
      }
    },
    (res) => {
      if (res.statusCode !== 200) {
        res.resume();
        if (activeSession === session && !session.stopping) {
          cleanupSessionObject(session);
          resetTunnelState(`控制通道异常 (HTTP ${res.statusCode})`);
        }
        return;
      }

      let buffer = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => {
        buffer += chunk;
        let idx;
        while ((idx = buffer.indexOf('\n\n')) !== -1) {
          const frame = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          for (const rawLine of frame.split('\n')) {
            const line = rawLine.trim();
            if (!line.startsWith('data:')) continue;
            const jsonText = line.slice(5).trim();
            if (!jsonText) continue;
            try {
              const ev = JSON.parse(jsonText);
              handleCoreEvent(session, ev);
            } catch (_) {
              // ignore malformed SSE line
            }
          }
        }
      });

      res.on('end', () => {
        if (activeSession !== session) return;
        const errMsg = session.stopping ? '' : (session.lastError || '核心进程意外退出');
        if (!session.stopping) {
          appendLog(errMsg);
        }
        cleanupSessionObject(session);
        resetTunnelState(errMsg);
      });
    }
  );

  req.on('error', (err) => {
    if (activeSession !== session) return;
    if (session.stopping) {
      cleanupSessionObject(session);
      resetTunnelState('');
      return;
    }
    const errMsg = session.lastError || `与核心通信中断: ${err.message}`;
    appendLog(errMsg);
    cleanupSessionObject(session);
    resetTunnelState(errMsg);
  });

  session.sseReq = req;
  req.end();
}

function cleanupSessionObject(session) {
  if (session.sseReq) {
    try {
      session.sseReq.destroy();
    } catch (_) {
      // ignore
    }
    session.sseReq = null;
  }
  if (session.configFile) {
    try {
      if (fs.existsSync(session.configFile)) {
        fs.unlinkSync(session.configFile);
      }
    } catch (_) {
      // ignore
    }
  }
  if (activeSession === session) {
    activeSession = null;
  }
}

async function startTunnel(opts = {}) {
  if (activeSession) {
    throw new Error('隧道已处于运行或连接中状态');
  }

  const rawProxy = String(opts.proxy || '').trim();
  if (!rawProxy) {
    throw new Error('请先填写 SOCKS5 代理地址（例如 192.168.43.1:7890）');
  }

  const dnsList = String(opts.dns ?? '')
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const mtu = Number(opts.mtu) > 0 ? Math.floor(Number(opts.mtu)) : 1500;
  const enableIPv6 = Boolean(opts.enableIPv6);
  const username = String(opts.username || '');
  const password = String(opts.password || '');

  // Persist user preferences immediately.
  saveSettings({
    proxy: rawProxy,
    username,
    password,
    dns: String(opts.dns ?? ''),
    mtu,
    enableIPv6
  });

  const bin = resolveCoreBinary();
  const port = await allocateLoopbackPort();
  const token = crypto.randomBytes(24).toString('hex');

  const configFile = path.join(os.tmpdir(), `tun2socks-app-${crypto.randomBytes(8).toString('hex')}.json`);
  const coreConfig = {
    proxy: rawProxy,
    username,
    password,
    dns: dnsList,
    mtu,
    enable_ipv6: enableIPv6,
    log_level: 'info',
    control_addr: `127.0.0.1:${port}`,
    control_token: token,
    parent_pid: process.pid
  };
  fs.writeFileSync(configFile, JSON.stringify(coreConfig), { mode: 0o600 });

  const session = {
    port,
    token,
    rawProxy,
    configFile,
    child: null,
    sseReq: null,
    stopping: false,
    aborted: false,
    abortError: '',
    lastError: ''
  };
  activeSession = session;

  tunnelState = {
    ...tunnelState,
    status: 'connecting',
    proxy: rawProxy,
    error: ''
  };
  broadcastState();
  appendLog(`正在启动 tun2socks，目标代理：${rawProxy}`);

  try {
    if (process.platform === 'darwin') {
      const isRoot = typeof process.getuid === 'function' && process.getuid() === 0;
      if (isRoot) {
        spawnDirectCore(session, bin, configFile);
      } else {
        appendLog('请求 macOS 管理员权限以创建虚拟网卡并配置系统路由...');
        await launchElevatedMacOS(bin, configFile);
      }
    } else if (process.platform === 'win32') {
      const isAdmin = await isWindowsAdmin();
      if (isAdmin) {
        spawnDirectCore(session, bin, configFile);
      } else {
        appendLog('请求 Windows 管理员权限 (UAC) 以创建 Wintun 虚拟网卡并配置路由...');
        await launchElevatedWindows(bin, configFile);
      }
    } else {
      const canDirect = await hasLinuxNetAdmin(bin);
      if (canDirect) {
        spawnDirectCore(session, bin, configFile);
      } else {
        appendLog('请求 Linux 管理员权限 (pkexec)...');
        spawnDirectCore(session, 'pkexec', configFile, bin);
      }
    }

    await waitForControlServer(session, 15000);
    connectEventStream(session);
    return { started: true };
  } catch (err) {
    const msg = err.message || String(err);
    appendLog(`启动失败: ${msg}`);
    cleanupSessionObject(session);
    resetTunnelState(msg);
    throw err;
  }
}

function spawnDirectCore(session, cmd, configFile, pkexecTargetBin = null) {
  const args = pkexecTargetBin
    ? [pkexecTargetBin, '--config', configFile, '--delete-config']
    : ['--config', configFile, '--delete-config'];
  const workDir = pkexecTargetBin ? path.dirname(pkexecTargetBin) : path.dirname(cmd);

  const child = spawn(cmd, args, {
    cwd: workDir,
    stdio: ['ignore', 'ignore', 'pipe'],
    windowsHide: true
  });
  session.child = child;

  let stderrBuf = '';
  if (child.stderr) {
    child.stderr.on('data', (chunk) => {
      stderrBuf += chunk.toString('utf8');
    });
  }

  child.on('error', (err) => {
    session.aborted = true;
    session.abortError = err.message;
  });

  child.on('exit', (code) => {
    if (code && code !== 0 && !session.stopping) {
      session.aborted = true;
      session.abortError = stderrBuf.trim() || `tun2socks-core 退出 (code ${code})`;
    }
  });
}

async function stopTunnel() {
  const session = activeSession;
  if (!session) {
    resetTunnelState('');
    return { stopped: true };
  }

  if (session.stopping) {
    return { stopped: true };
  }
  session.stopping = true;
  appendLog('正在断开隧道并恢复系统路由...');

  try {
    await controlRequest(session.port, session.token, 'POST', '/stop', 4000);
  } catch (_) {
    // Core may already be stopping or exited.
  }

  // Wait up to 5s for the control server to go away cleanly.
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline && activeSession === session) {
    try {
      await controlRequest(session.port, session.token, 'GET', '/health', 400);
      await new Promise((r) => setTimeout(r, 150));
    } catch (_) {
      break;
    }
  }

  if (session.child && !session.child.killed) {
    try {
      session.child.kill('SIGTERM');
    } catch (_) {
      // ignore
    }
  }

  cleanupSessionObject(session);
  resetTunnelState('');
  return { stopped: true };
}

function testProxy(opts = {}) {
  return new Promise((resolve, reject) => {
    let bin;
    try {
      bin = resolveCoreBinary();
    } catch (err) {
      reject(err);
      return;
    }

    const args = ['--test-proxy', String(opts.proxy || '').trim()];
    if (opts.username) args.push('--user', String(opts.username));
    if (opts.password) args.push('--pass', String(opts.password));

    execFile(bin, args, { timeout: 8000, windowsHide: true }, (err, stdout, stderr) => {
      const out = String(stdout || '').trim();
      if (out) {
        try {
          resolve(JSON.parse(out));
          return;
        } catch (_) {
          // fall through
        }
      }
      if (err) {
        reject(new Error((stderr || err.message || 'SOCKS5 测试失败').trim()));
        return;
      }
      reject(new Error('核心未返回有效测试结果'));
    });
  });
}

function createWindow() {
  const iconPath = path.join(__dirname, '..', 'assets', 'icon.png');
  mainWindow = new BrowserWindow({
    width: 440,
    height: 670,
    minWidth: 400,
    minHeight: 580,
    resizable: true,
    title: 'Tun2Socks',
    icon: fs.existsSync(iconPath) ? iconPath : undefined,
    autoHideMenuBar: true,
    backgroundColor: '#0f172a',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  });

  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));

  mainWindow.on('close', (event) => {
    if (!isQuitting && tray) {
      event.preventDefault();
      mainWindow.hide();
    }
  });
}

function updateTrayMenu() {
  if (!tray) return;
  const statusLabel =
    tunnelState.status === 'connected'
      ? `已连接: ${tunnelState.proxy}`
      : tunnelState.status === 'connecting'
        ? '连接中...'
        : '未连接';

  const saved = loadSettings();
  const canQuickConnect = tunnelState.status === 'disconnected' && Boolean(saved.proxy);

  const menu = Menu.buildFromTemplate([
    { label: `Tun2Socks — ${statusLabel}`, enabled: false },
    { type: 'separator' },
    {
      label: '显示主窗口',
      click: () => {
        if (mainWindow) {
          mainWindow.show();
          mainWindow.focus();
        }
      }
    },
    tunnelState.status === 'disconnected'
      ? {
          label: saved.proxy ? `开启 (${saved.proxy})` : '开启（请先填写地址）',
          enabled: canQuickConnect,
          click: () => {
            startTunnel(saved).catch((e) => appendLog(`开启失败: ${e.message}`));
          }
        }
      : {
          label: '断开连接',
          click: () => {
            stopTunnel();
          }
        },
    { type: 'separator' },
    {
      label: '退出并恢复路由',
      click: async () => {
        isQuitting = true;
        await stopTunnel();
        app.quit();
      }
    }
  ]);

  tray.setContextMenu(menu);
  tray.setToolTip(`Tun2Socks (${statusLabel})`);
}

function createTray() {
  const trayIconPath = path.join(__dirname, '..', 'assets', 'tray.png');
  if (!fs.existsSync(trayIconPath)) return;
  try {
    let img = nativeImage.createFromPath(trayIconPath);
    if (process.platform === 'darwin') {
      img = img.resize({ width: 18, height: 18 });
    }
    tray = new Tray(img);
    tray.on('click', () => {
      if (!mainWindow) return;
      if (mainWindow.isVisible()) {
        mainWindow.focus();
      } else {
        mainWindow.show();
      }
    });
    updateTrayMenu();
  } catch (err) {
    appendLog(`托盘初始化跳过: ${err.message}`);
  }
}

function registerIPC() {
  ipcMain.handle('tun:getState', () => ({ ...tunnelState }));
  ipcMain.handle('tun:getLogs', () => [...logBuffer]);
  ipcMain.handle('tun:clearLogs', () => {
    logBuffer = [];
    return { cleared: true };
  });
  ipcMain.handle('tun:getSettings', () => loadSettings());
  ipcMain.handle('tun:saveSettings', (_ev, partial) => saveSettings(partial));
  ipcMain.handle('tun:getPlatform', () => ({
    platform: process.platform,
    arch: process.arch
  }));
  ipcMain.handle('tun:testProxy', (_ev, opts) => testProxy(opts));
  ipcMain.handle('tun:start', (_ev, opts) => startTunnel(opts));
  ipcMain.handle('tun:stop', () => stopTunnel());
}

app.whenReady().then(() => {
  if (!gotLock) return;
  registerIPC();
  createWindow();
  createTray();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow();
    } else if (mainWindow) {
      mainWindow.show();
      mainWindow.focus();
    }
  });
});

app.on('before-quit', async (event) => {
  if (activeSession && !isQuitting) {
    event.preventDefault();
    isQuitting = true;
    await stopTunnel();
    app.quit();
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin' && !tray) {
    app.quit();
  }
});
