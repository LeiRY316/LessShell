"use strict";

/** Less Shell 桌面工作台。
 *
 * 网关始终是独立进程：关闭窗口不会停止网关。桌面壳只负责启动、探测、
 * 重启和呈现状态；模型配置仅允许 local/offline，不提供云端回退。
 */
const { app, BrowserWindow, Menu, dialog, ipcMain, shell } = require("electron");
const { spawn } = require("child_process");
const http = require("http");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { pathToFileURL } = require("url");

const {
  configPath: defaultConfigPath,
  loadConfig,
  loadConfigWithWarning,
  saveConfig,
  validateConfig,
  buildGatewayArgs,
} = require("./config.cjs");

const DEFAULT_CONSOLE = "http://127.0.0.1:8800";
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost"]);
let consoleConfigError = null;
let CONSOLE = DEFAULT_CONSOLE;
try {
  const parsed = new URL(process.env.LESSHELL_UI_URL || DEFAULT_CONSOLE);
  if (parsed.protocol !== "http:" || !LOOPBACK_HOSTS.has(parsed.hostname)
      || parsed.username || parsed.password || parsed.pathname !== "/"
      || parsed.search || parsed.hash) {
    throw new Error("仅允许 http://127.0.0.1 或 http://localhost 的回环地址");
  }
  const connectHost = parsed.hostname === "localhost" ? "127.0.0.1" : parsed.hostname;
  CONSOLE = `http://${connectHost}:${parsed.port || 80}`;
} catch (error) {
  consoleConfigError = `LESSHELL_UI_URL 无效：${error.message}`;
}
const DATA_DIR = path.join(os.homedir(), ".local/share/lesshell-desktop");
const PID_FILE = path.join(DATA_DIR, "gateway.pid");
const LOG_FILE = path.join(DATA_DIR, "gateway.log");
const ERROR_PAGE = path.join(__dirname, "error.html");
const SETTINGS_PAGE = path.join(__dirname, "settings.html");
const APP_VERSION = "0.2.0";

let mainWindow = null;
let settingsWindow = null;
let managedChild = null;
let stopping = false;
let gatewayStatus = {
  status: "stopped",
  managed: false,
  pid: null,
  backend: null,
  startedAt: null,
  lastError: null,
  configPath: defaultConfigPath(),
};

function delay(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function executableFile(candidate) {
  try {
    if (!fs.statSync(candidate).isFile()) return false;
    fs.accessSync(candidate, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function pathCandidates(command) {
  return String(process.env.PATH || "").split(path.delimiter).filter(Boolean)
    .map(directory => path.join(directory, command));
}

function lesshellBin() {
  const repo = process.env.LESSHELL_REPO
    ? path.resolve(process.env.LESSHELL_REPO.replace(/^~(?=$|\/)/, os.homedir()))
    : null;
  const candidates = [
    process.env.LESSHELL_BIN,
    path.join(DATA_DIR, "venv/bin/lesshell"),
    repo ? path.join(repo, ".venv/bin/lesshell") : null,
    path.resolve(__dirname, "../../.venv/bin/lesshell"),
    path.join(os.homedir(), ".local/bin/lesshell"),
    ...pathCandidates("lesshell"),
  ].filter(Boolean);
  return candidates.find(executableFile) || candidates[0];
}

function projectRoot() {
  const explicit = process.env.LESSHELL_PROJECT_ROOT;
  if (explicit) return path.resolve(
    explicit === "~" ? os.homedir() : explicit.replace(/^~(?=$|\/)/, os.homedir()));
  const candidates = [
    process.env.LESSHELL_PROJECT_ROOT,
    process.env.LESSHELL_REPO,
    path.resolve(__dirname, "../.."),
  ].filter(Boolean).map(candidate => path.resolve(
    candidate === "~" ? os.homedir() : candidate.replace(/^~(?=$|\/)/, os.homedir())));
  return candidates.find(candidate => fs.existsSync(path.join(candidate, "lesshell", "cli.py")))
    || DATA_DIR;
}

function runtimeDir() {
  const explicit = process.env.LESSHELL_RUNTIME;
  if (explicit) {
    const expanded = explicit === "~" ? os.homedir()
      : explicit.replace(/^~(?=$|\/)/, os.homedir());
    return path.resolve(expanded);
  }
  return path.join(DATA_DIR, "runtime");
}

function ensureDataDir() {
  fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
}

function readPidFile() {
  try {
    const text = fs.readFileSync(PID_FILE, "utf8").trim();
    const pid = Number(text);
    if (!Number.isInteger(pid) || pid <= 1 || pid === process.pid) {
      fs.unlinkSync(PID_FILE);
      return null;
    }
    return pid;
  } catch {
    return null;
  }
}

function writePidFile(pid) {
  ensureDataDir();
  const temporary = `${PID_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${pid}\n`, { mode: 0o600 });
  fs.renameSync(temporary, PID_FILE);
  fs.chmodSync(PID_FILE, 0o600);
}

function removePidFile() {
  try { fs.unlinkSync(PID_FILE); } catch { /* 不存在 */ }
}

function processCommand(pid) {
  try {
    return fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0").filter(Boolean);
  } catch {
    return [];
  }
}

function isLesshellGateway(pid) {
  if (!Number.isInteger(pid) || pid <= 1 || pid === process.pid) return false;
  const args = processCommand(pid);
  if (!args.includes("gateway")) return false;
  const names = args.slice(0, 4).map(item => path.basename(item));
  return names.some(name => name === "lesshell" || name === "lesshell.py")
    || (names.includes("cli.py") && args.some(item => /lesshell/i.test(item)));
}

function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 1) return false;
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    if (stat.slice(stat.lastIndexOf(")") + 2).startsWith("Z")) return false;
  } catch {
    // /proc 不可用时仍使用 kill(0) 判断。
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code === "EPERM";
  }
}

function signalGateway(pid, signal) {
  if (!isLesshellGateway(pid)) return false;
  try {
    process.kill(pid, signal);
    return true;
  } catch (error) {
    if (error.code === "ESRCH") return false;
    throw error;
  }
}

function httpText(url, timeoutMs = 800, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.get(url, { headers }, res => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", chunk => {
        body += chunk;
        if (body.length > 1024 * 1024) req.destroy(new Error("response too large"));
      });
      res.on("end", () => resolve({ status: res.statusCode || 0, body }));
      res.on("error", reject);
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error("timeout")));
    req.on("error", reject);
  });
}

async function probeGateway(timeoutMs = 800) {
  if (consoleConfigError) return { up: false, state: null };
  try {
    const page = await httpText(`${CONSOLE}/`, timeoutMs);
    if (page.status !== 200) return { up: false, state: null };
    const match = page.body.match(/<meta\s+name="lesshell-operator-token"\s+content="([^"]+)"/i);
    if (!match) return { up: false, state: null };
    const response = await httpText(`${CONSOLE}/api/state`, timeoutMs, {
      "x-lesshell-operator-token": match[1],
    });
    if (response.status !== 200) return { up: false, state: null };
    return { up: true, state: JSON.parse(response.body) };
  } catch {
    return { up: false, state: null };
  }
}

async function waitForGateway(timeoutMs = 25000, child = null) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child && (child.exitCode !== null || child.signalCode !== null)) return null;
    const result = await probeGateway(1000);
    if (result.up) return result.state;
    await delay(350);
  }
  return null;
}

async function waitForGatewayStop(pid, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!pidAlive(pid)) return true;
    await delay(150);
  }
  return !pidAlive(pid);
}

function setGatewayStatus(patch) {
  gatewayStatus = { ...gatewayStatus, ...patch };
  for (const win of BrowserWindow.getAllWindows()) {
    if (!win.isDestroyed()) win.webContents.send("lesshell:status", publicStatus());
  }
}

function publicStatus() {
  const online = gatewayStatus.status === "running";
  return {
    ...gatewayStatus,
    online,
    connected: online,
    state: online ? "online" : "offline",
    mBackend: gatewayStatus.backend,
    modelName: gatewayStatus.backend,
    message: gatewayStatus.lastError,
    version: APP_VERSION,
    consoleUrl: CONSOLE,
    logFile: LOG_FILE,
    now: Date.now(),
  };
}

async function refreshGatewayStatus() {
  if (gatewayStatus.status === "starting" || gatewayStatus.status === "stopping") {
    return publicStatus();
  }
  const result = await probeGateway();
  if (result.up) {
    const pid = readPidFile();
    const managed = Boolean(pid && isLesshellGateway(pid));
    setGatewayStatus({
      status: "running",
      managed,
      pid: managed ? pid : null,
      backend: result.state?.m_backend || null,
      lastError: managed ? null : "网关由其他进程管理",
    });
  } else if (gatewayStatus.status === "running") {
    setGatewayStatus({ status: "error", lastError: "网关连接中断" });
  }
  return publicStatus();
}

async function stopGateway() {
  const recordedPid = readPidFile();
  const childPid = managedChild && isLesshellGateway(managedChild.pid) ? managedChild.pid : null;
  const pid = recordedPid || childPid;
  if (!pid) {
    managedChild = null;
    setGatewayStatus({ status: "stopped", managed: false, pid: null });
    return true;
  }
  if (!isLesshellGateway(pid)) {
    removePidFile();
    setGatewayStatus({ status: "stopped", managed: false, pid: null });
    return true;
  }

  stopping = true;
  setGatewayStatus({ status: "stopping", pid, lastError: null });
  try {
    signalGateway(pid, "SIGTERM");
    if (!(await waitForGatewayStop(pid))) {
      signalGateway(pid, "SIGKILL");
      if (!(await waitForGatewayStop(pid, 2000))) {
        throw new Error("网关进程未能在超时内停止，已拒绝启动新进程");
      }
    }
    removePidFile();
    managedChild = null;
    setGatewayStatus({ status: "stopped", managed: false, pid: null, startedAt: null });
    return true;
  } finally {
    stopping = false;
  }
}

async function startGateway() {
  if (consoleConfigError) throw new Error(consoleConfigError);
  const existing = await probeGateway();
  if (existing.up) {
    const pid = readPidFile();
    const managed = Boolean(pid && isLesshellGateway(pid));
    setGatewayStatus({
      status: "running",
      managed,
      pid: managed ? pid : null,
      backend: existing.state?.m_backend || null,
      lastError: managed ? null : "网关已由其他进程启动；桌面壳不会接管或停止它",
      startedAt: managed ? Date.now() : null,
    });
    return publicStatus();
  }

  const config = loadConfig();
  const checked = validateConfig(config);
  if (!checked.ok) {
    const error = new Error(checked.errors.join("；"));
    error.code = "INVALID_CONFIG";
    throw error;
  }

  const existingPid = readPidFile();
  if (existingPid && isLesshellGateway(existingPid) && pidAlive(existingPid)) {
    const state = await waitForGateway(5000);
    if (state) {
      setGatewayStatus({
        status: "running",
        managed: true,
        pid: existingPid,
        backend: state.m_backend || null,
        lastError: null,
      });
      return publicStatus();
    }
    throw new Error("已有 Less Shell 网关进程，但操作员接口未就绪");
  }
  removePidFile();

  const binary = lesshellBin();
  if (!binary || !fs.existsSync(binary)) {
    throw new Error("找不到 lesshell 可执行文件；请设置 LESSHELL_BIN 或先安装项目");
  }

  ensureDataDir();
  const args = buildGatewayArgs(config);
  args.push("--runtime", runtimeDir());
  const logFd = fs.openSync(LOG_FILE, "a", 0o600);
  fs.writeSync(logFd, `\n--- desktop spawn ${new Date().toISOString()} ${JSON.stringify(args)}\n`);
  setGatewayStatus({
    status: "starting",
    managed: true,
    pid: null,
    backend: config.backend,
    lastError: null,
    startedAt: Date.now(),
  });

  let child;
  try {
    child = spawn(binary, args, {
      cwd: projectRoot(),
      detached: true,
      shell: false,
      stdio: ["ignore", logFd, logFd],
      env: { ...process.env, LESSHELL_M_BACKEND: config.backend },
    });
    child.unref();
  } finally {
    fs.closeSync(logFd);
  }
  managedChild = child;
  try {
    if (child.pid) writePidFile(child.pid);
  } catch (error) {
    if (child.pid && isLesshellGateway(child.pid)) signalGateway(child.pid, "SIGTERM");
    managedChild = null;
    throw new Error(`无法写入网关 PID 文件：${error.message}`);
  }
  setGatewayStatus({ pid: child.pid || null });

  child.once("error", error => {
    if (!stopping) setGatewayStatus({ status: "error", lastError: `网关启动失败：${error.message}` });
  });
  child.once("exit", code => {
    if (stopping) return;
    if (gatewayStatus.status === "starting" || gatewayStatus.status === "running") {
      setGatewayStatus({
        status: "error",
        managed: false,
        pid: null,
        lastError: `网关进程已退出（code=${code}）`,
      });
    }
  });

  const state = await waitForGateway(25000, child);
  if (!state) {
    const pid = child.pid;
    if (pid && isLesshellGateway(pid)) signalGateway(pid, "SIGTERM");
    removePidFile();
    managedChild = null;
    setGatewayStatus({ status: "error", managed: false, pid: null, lastError: "网关启动超时；请查看日志" });
    throw new Error("网关启动超时；请查看日志");
  }
  setGatewayStatus({
    status: "running",
    managed: true,
    pid: child.pid || null,
    backend: state.m_backend || config.backend,
    lastError: null,
  });
  return publicStatus();
}

async function restartGateway() {
  const pid = readPidFile();
  const probe = await probeGateway();
  if (probe.up && (!pid || !isLesshellGateway(pid))) {
    const error = new Error("当前网关由其他进程管理，无法应用桌面端模型配置");
    error.code = "EXTERNAL_GATEWAY";
    throw error;
  }
  await stopGateway();
  return startGateway();
}

function showMainError(reason) {
  if (!mainWindow || mainWindow.isDestroyed()) return;
  const url = new URL(ERROR_PAGE, "file://");
  url.searchParams.set("console", CONSOLE);
  if (reason) url.searchParams.set("reason", reason);
  mainWindow.loadFile(ERROR_PAGE, { search: url.searchParams.toString() });
}

function createMainWindow() {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.show();
    mainWindow.focus();
    return mainWindow;
  }
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 920,
    minWidth: 1100,
    minHeight: 720,
    backgroundColor: "#0f242c",
    title: "Less Shell · 本地安全工作台",
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "preload.cjs"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  mainWindow.on("closed", () => { mainWindow = null; });
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  mainWindow.webContents.on("will-navigate", (event, url) => {
    try {
      const target = new URL(url);
      const errorPage = pathToFileURL(ERROR_PAGE);
      const isErrorPage = target.protocol === "file:" && target.pathname === errorPage.pathname;
      if (url !== CONSOLE && !isErrorPage) event.preventDefault();
    } catch {
      event.preventDefault();
    }
  });
  mainWindow.webContents.session.setPermissionRequestHandler((_webContents, _permission, callback) => callback(false));
  mainWindow.webContents.on("did-fail-load", (event, errorCode, errorDescription, validatedURL, isMainFrame) => {
    if (!isMainFrame || errorCode === -3 || validatedURL.startsWith("file:")) return;
    showMainError(`${errorDescription}（${errorCode}）`);
  });
  showMainError(consoleConfigError || "网关默认停用。确认本机配置后，点击“启动网关”显式启用。");
  return mainWindow;
}

function createSettingsWindow() {
  if (settingsWindow && !settingsWindow.isDestroyed()) {
    settingsWindow.show();
    settingsWindow.focus();
    return settingsWindow;
  }
  settingsWindow = new BrowserWindow({
    width: 780,
    height: 860,
    minWidth: 680,
    minHeight: 700,
    backgroundColor: "#0f242c",
    title: "Less Shell · 模型与运行配置",
    autoHideMenuBar: true,
    parent: mainWindow && !mainWindow.isDestroyed() ? mainWindow : undefined,
    modal: Boolean(mainWindow && !mainWindow.isDestroyed()),
    webPreferences: {
      preload: path.join(__dirname, "preload.cjs"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  settingsWindow.on("closed", () => { settingsWindow = null; });
  settingsWindow.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  settingsWindow.webContents.on("will-navigate", (event, url) => {
    try {
      const target = new URL(url);
      const settingsPage = pathToFileURL(SETTINGS_PAGE);
      const isSettingsPage = target.protocol === "file:" && target.pathname === settingsPage.pathname;
      if (!isSettingsPage) event.preventDefault();
    } catch {
      event.preventDefault();
    }
  });
  settingsWindow.webContents.session.setPermissionRequestHandler((_webContents, _permission, callback) => callback(false));
  settingsWindow.loadFile(SETTINGS_PAGE);
  return settingsWindow;
}

function requireSettingsSender(event) {
  if (!settingsWindow || event.sender !== settingsWindow.webContents) {
    throw new Error("设置接口仅允许配置窗口调用");
  }
}

function requireAppSender(event, label = "工作台") {
  const isMain = mainWindow && event.sender === mainWindow.webContents;
  const isSettings = settingsWindow && event.sender === settingsWindow.webContents;
  if (!isMain && !isSettings) throw new Error(`${label}接口仅允许工作台窗口调用`);
}

function installIpc() {
  ipcMain.handle("lesshell:open-models", event => {
    requireAppSender(event, "模型设置");
    createSettingsWindow();
    return true;
  });
  ipcMain.handle("lesshell:open-logs", event => {
    requireAppSender(event, "日志");
    shell.openPath(LOG_FILE);
    return true;
  });
  ipcMain.handle("lesshell:get-shell-info", event => {
    requireAppSender(event, "状态");
    return publicStatus();
  });
  ipcMain.handle("lesshell:start-gateway", async event => {
    requireAppSender(event, "启动网关");
    const status = await startGateway();
    if (mainWindow && !mainWindow.isDestroyed() && mainWindow.webContents.getURL().startsWith("file:")) {
      mainWindow.loadURL(CONSOLE).catch(() => {});
    }
    return status;
  });
  ipcMain.handle("lesshell:get-config", event => {
    requireSettingsSender(event);
    const loaded = loadConfigWithWarning();
    return { ...loaded, status: publicStatus() };
  });
  ipcMain.handle("lesshell:validate-config", (event, config) => {
    requireSettingsSender(event);
    return validateConfig(config);
  });
  ipcMain.handle("lesshell:preview-args", (event, config) => {
    requireSettingsSender(event);
    try { return { args: buildGatewayArgs(config) }; }
    catch (error) { return { args: [], error: error.message }; }
  });
  ipcMain.handle("lesshell:save-config", (event, config) => {
    requireSettingsSender(event);
    return saveConfig(config);
  });
  ipcMain.handle("lesshell:choose-model-folder", async event => {
    requireSettingsSender(event);
    const current = loadConfig().modelPath;
    const result = await dialog.showOpenDialog(settingsWindow, {
      title: "选择本地 M 模型目录",
      defaultPath: fs.existsSync(current) ? current : os.homedir(),
      properties: ["openDirectory"],
    });
    return { canceled: result.canceled, path: result.filePaths[0] || "" };
  });
  ipcMain.handle("lesshell:choose-python", async event => {
    requireSettingsSender(event);
    const current = loadConfig().pythonPath;
    const result = await dialog.showOpenDialog(settingsWindow, {
      title: "选择本地 M Python 解释器",
      defaultPath: fs.existsSync(current) ? current : os.homedir(),
      properties: ["openFile"],
    });
    return { canceled: result.canceled, path: result.filePaths[0] || "" };
  });
  ipcMain.handle("lesshell:restart-gateway", async event => {
    requireAppSender(event, "重启网关");
    return restartGateway();
  });
  ipcMain.handle("lesshell:get-status", async event => {
    requireSettingsSender(event);
    return refreshGatewayStatus();
  });
  ipcMain.handle("lesshell:close", event => {
    requireSettingsSender(event);
    settingsWindow?.close();
  });
}

function installMenu() {
  const template = [
    {
      label: "文件",
      submenu: [
        { label: "模型与运行配置…", accelerator: "CmdOrCtrl+,", click: createSettingsWindow },
        { label: "打开网关日志", accelerator: "CmdOrCtrl+Shift+L", click: () => shell.openPath(LOG_FILE) },
        { type: "separator" },
        { label: "退出工作台", accelerator: "CmdOrCtrl+Q", click: () => app.quit() },
      ],
    },
    {
      label: "视图",
      submenu: [
        { label: "刷新", accelerator: "CmdOrCtrl+R", click: () => mainWindow?.webContents.reload() },
        { type: "separator" },
        { label: "放大", accelerator: "CmdOrCtrl+Plus", click: () => mainWindow?.webContents.zoomIn() },
        { label: "缩小", accelerator: "CmdOrCtrl+-", click: () => mainWindow?.webContents.zoomOut() },
        { label: "恢复缩放", accelerator: "CmdOrCtrl+0", click: () => mainWindow?.webContents.setZoomLevel(0) },
        { type: "separator" },
        { label: "全屏", accelerator: "F11", click: () => mainWindow?.setFullScreen(!mainWindow.isFullScreen()) },
      ],
    },
    {
      label: "帮助",
      submenu: [
        {
          label: "关于 Less Shell",
          click: () => dialog.showMessageBox(mainWindow || undefined, {
            type: "info",
            title: "关于 Less Shell",
            message: "Less Shell 桌面工作台",
            detail: `版本 ${APP_VERSION}\n网关独立运行；模型配置仅支持本地 local 与离线 offline。`,
          }),
        },
      ],
    },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on("second-instance", () => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.show();
      mainWindow.focus();
    } else {
      createMainWindow();
    }
  });

  app.whenReady().then(async () => {
    installIpc();
    installMenu();
    createMainWindow();
    const existing = await probeGateway();
    if (existing.up && mainWindow && !mainWindow.isDestroyed()) {
      await refreshGatewayStatus();
      mainWindow.loadURL(CONSOLE).catch(() => {});
    } else if (consoleConfigError) {
      showMainError(consoleConfigError);
    }
    app.on("activate", () => {
      if (BrowserWindow.getAllWindows().length === 0) createMainWindow();
    });
    setInterval(async () => {
      const previous = gatewayStatus.status;
      const status = await refreshGatewayStatus().catch(() => publicStatus());
      if (previous !== "running" && status.status === "running" && mainWindow && !mainWindow.isDestroyed()) {
        const currentUrl = mainWindow.webContents.getURL();
        if (currentUrl.startsWith("file:")) mainWindow.loadURL(CONSOLE).catch(() => {});
      }
    }, 5000);
  });

  app.on("window-all-closed", () => app.quit());
}
