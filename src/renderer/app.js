'use strict';

const $ = (id) => document.getElementById(id);

let currentState = {
  status: 'disconnected',
  connectedAt: 0,
  stats: { upRate: 0, downRate: 0, upTotal: 0, downTotal: 0, connections: 0 }
};

let toastTimer = null;

function showToast(msg, kind = 'info', durationMs = 4000) {
  const el = $('toast');
  if (!msg) {
    el.classList.add('hidden');
    return;
  }
  el.textContent = msg;
  el.className = `toast ${kind === 'error' ? 'error' : kind === 'ok' ? 'ok' : ''}`;
  clearTimeout(toastTimer);
  if (durationMs > 0) {
    toastTimer = setTimeout(() => {
      el.classList.add('hidden');
    }, durationMs);
  }
}

function formatBytes(n) {
  const num = Number(n) || 0;
  if (num < 1024) return `${num} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
  if (num < 1024 * 1024 * 1024) return `${(num / (1024 * 1024)).toFixed(2)} MB`;
  return `${(num / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatDuration(ms) {
  if (!ms || ms < 0) return '-';
  const totalSec = Math.floor(ms / 1000);
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  const pad = (x) => String(x).padStart(2, '0');
  return h > 0 ? `${pad(h)}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
}

function formatLogLine(entry) {
  const d = new Date(entry.ts || Date.now());
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `[${hh}:${mm}:${ss}] ${entry.line}`;
}

function appendLogEntry(entry) {
  const box = $('logsBox');
  const line = formatLogLine(entry);
  box.textContent += (box.textContent ? '\n' : '') + line;
  if (box.textContent.length > 60000) {
    box.textContent = box.textContent.slice(-45000);
  }
  box.scrollTop = box.scrollHeight;
}

function collectFormOptions() {
  return {
    proxy: $('proxyInput').value.trim(),
    username: $('usernameInput').value,
    password: $('passwordInput').value,
    dns: $('dnsInput').value.trim(),
    mtu: Number($('mtuInput').value) || 1500,
    enableIPv6: $('ipv6Checkbox').checked
  };
}

function renderRecentProxies(list = []) {
  const row = $('recentRow');
  row.innerHTML = '';
  const locked = currentState.status !== 'disconnected';
  if (!Array.isArray(list) || list.length === 0) {
    row.classList.add('hidden');
    return;
  }
  row.classList.remove('hidden');
  for (const addr of list) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'chip';
    btn.textContent = addr;
    btn.disabled = locked;
    btn.addEventListener('click', () => {
      if (currentState.status !== 'disconnected') return;
      $('proxyInput').value = addr;
      window.tunAPI.saveSettings(collectFormOptions()).catch(() => {});
    });
    row.appendChild(btn);
  }
}

function setInputsDisabled(disabled) {
  $('proxyInput').disabled = disabled;
  $('usernameInput').disabled = disabled;
  $('passwordInput').disabled = disabled;
  $('dnsInput').disabled = disabled;
  $('mtuInput').disabled = disabled;
  $('ipv6Checkbox').disabled = disabled;
  for (const chip of $('recentRow').querySelectorAll('button.chip')) {
    chip.disabled = disabled;
  }
}

function renderState(state) {
  const prevError = currentState.error;
  currentState = state || currentState;

  const dot = $('headerDot');
  const btn = $('toggleBtn');
  const title = $('statusTitle');
  const meta = $('statusMeta');

  dot.className = 'logo-dot';
  btn.className = 'power-btn';

  if (currentState.status === 'connected') {
    dot.classList.add('connected');
    btn.classList.add('connected');
    title.textContent = '全局代理已开启';
    const dnsText =
      Array.isArray(currentState.dns) && currentState.dns.length > 0
        ? ` · DNS ${currentState.dns.join(', ')}`
        : '';
    meta.textContent = `socks5://${currentState.proxy}${dnsText}`;
    setInputsDisabled(true);
  } else if (currentState.status === 'connecting') {
    dot.classList.add('connecting');
    btn.classList.add('connecting');
    title.textContent = '正在开启...';
    meta.textContent = '正在创建虚拟网卡并配置系统路由';
    setInputsDisabled(true);
  } else {
    title.textContent = '未开启';
    meta.textContent = currentState.error
      ? currentState.error
      : '填写 SOCKS5 地址后点击按钮接管本机流量';
    setInputsDisabled(false);
    if (currentState.error && currentState.error !== prevError) {
      showToast(currentState.error, 'error', 6000);
    }
  }

  renderStats();
}

function renderStats() {
  const st = currentState.stats || {};
  $('statUp').textContent = `${formatBytes(st.upRate)}/s · ${formatBytes(st.upTotal)}`;
  $('statDown').textContent = `${formatBytes(st.downRate)}/s · ${formatBytes(st.downTotal)}`;

  if (currentState.status === 'connected') {
    const ifaceText = [currentState.tunName, currentState.physicalIface].filter(Boolean).join(' → ');
    $('statIface').textContent = ifaceText || '-';
    const uptime = currentState.connectedAt ? formatDuration(Date.now() - currentState.connectedAt) : '-';
    $('statConn').textContent = `${st.connections || 0} · ${uptime}`;
  } else {
    $('statIface').textContent = '-';
    $('statConn').textContent = '0 · -';
  }
}

async function handleToggle() {
  if (currentState.status === 'connected' || currentState.status === 'connecting') {
    try {
      await window.tunAPI.stop();
      showToast('已关闭全局代理并恢复系统路由', 'ok', 3000);
    } catch (err) {
      showToast(err.message || String(err), 'error', 5000);
    }
    return;
  }

  const opts = collectFormOptions();
  if (!opts.proxy) {
    showToast('请先填写 SOCKS5 代理地址（例如 192.168.43.1:7890）', 'error', 4000);
    $('proxyInput').focus();
    return;
  }

  showToast('', 'info', 0);
  try {
    await window.tunAPI.start(opts);
    const settings = await window.tunAPI.getSettings();
    renderRecentProxies(settings.recentProxies);
  } catch (err) {
    showToast(err.message || String(err), 'error', 6000);
  }
}

async function handleTestProxy() {
  const opts = collectFormOptions();
  if (!opts.proxy) {
    showToast('请先填写 SOCKS5 代理地址', 'error', 3500);
    $('proxyInput').focus();
    return;
  }

  const btn = $('testProxyBtn');
  btn.disabled = true;
  btn.textContent = '测试中...';
  try {
    const res = await window.tunAPI.testProxy(opts);
    if (res && res.ok) {
      const authLabel = res.auth_method === 'userpass' ? '账密认证' : '免认证';
      showToast(`连通正常 · ${res.resolved_ip} · ${res.latency_ms} ms (${authLabel})`, 'ok', 4500);
    } else {
      showToast(`测试失败：${(res && res.error) || '无法连接到 SOCKS5 代理'}`, 'error', 6000);
    }
  } catch (err) {
    showToast(`测试失败：${err.message || String(err)}`, 'error', 6000);
  } finally {
    btn.disabled = false;
    btn.textContent = '测试连通性';
  }
}

function setupTabs() {
  const tabs = document.querySelectorAll('.tab');
  for (const tab of tabs) {
    tab.addEventListener('click', () => {
      const target = tab.dataset.tab;
      for (const t of tabs) t.classList.toggle('active', t === tab);
      for (const p of document.querySelectorAll('.panel')) {
        p.classList.toggle('active', p.id === `panel-${target}`);
      }
    });
  }
}

async function bootstrap() {
  setupTabs();

  const [platformInfo, settings, initialState, initialLogs] = await Promise.all([
    window.tunAPI.getPlatform(),
    window.tunAPI.getSettings(),
    window.tunAPI.getState(),
    window.tunAPI.getLogs()
  ]);

  if (platformInfo && platformInfo.platform) {
    const osLabel =
      platformInfo.platform === 'darwin'
        ? 'macOS'
        : platformInfo.platform === 'win32'
          ? 'Windows'
          : platformInfo.platform;
    $('headerSub').textContent = `${osLabel} 全局流量代理 · xjasonlyu/tun2socks`;
  }

  $('proxyInput').value = settings.proxy || '';
  $('usernameInput').value = settings.username || '';
  $('passwordInput').value = settings.password || '';
  $('dnsInput').value = settings.dns ?? '8.8.8.8, 1.1.1.1';
  $('mtuInput').value = settings.mtu || 1500;
  $('ipv6Checkbox').checked = Boolean(settings.enableIPv6);
  renderRecentProxies(settings.recentProxies);

  for (const entry of initialLogs) {
    appendLogEntry(entry);
  }
  renderState(initialState);

  window.tunAPI.onState((state) => {
    renderState(state);
    if (state.status === 'connected') {
      window.tunAPI.getSettings().then((s) => renderRecentProxies(s.recentProxies)).catch(() => {});
    }
  });
  window.tunAPI.onLog((entry) => appendLogEntry(entry));

  $('toggleBtn').addEventListener('click', handleToggle);
  $('testProxyBtn').addEventListener('click', handleTestProxy);

  $('proxyInput').addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' && currentState.status === 'disconnected') {
      handleToggle();
    }
  });

  // Auto-save form changes lazily.
  let saveTimer = null;
  const scheduleSave = () => {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => {
      window.tunAPI.saveSettings(collectFormOptions()).catch(() => {});
    }, 400);
  };
  for (const id of ['proxyInput', 'usernameInput', 'passwordInput', 'dnsInput', 'mtuInput', 'ipv6Checkbox']) {
    $(id).addEventListener('input', scheduleSave);
    $(id).addEventListener('change', scheduleSave);
  }

  $('clearLogsBtn').addEventListener('click', async () => {
    await window.tunAPI.clearLogs();
    $('logsBox').textContent = '';
  });

  $('copyLogsBtn').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('logsBox').textContent || '');
      showToast('日志已复制到剪贴板', 'ok', 2500);
    } catch (_) {
      showToast('复制失败', 'error', 2500);
    }
  });

  setInterval(() => {
    if (currentState.status === 'connected') {
      renderStats();
    }
  }, 1000);
}

bootstrap().catch((err) => {
  showToast(`初始化失败：${err.message || String(err)}`, 'error', 0);
});
