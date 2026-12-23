"use strict";

const api = window.lesshellDesktop;
const $ = id => document.getElementById(id);
const fields = {
  profileName: $("profile-name"),
  backend: $("backend"),
  modelPath: $("model-path"),
  pythonPath: $("python-path"),
  timeout: $("timeout"),
  maxLength: $("max-length"),
  overlap: $("overlap"),
  batchTimeout: $("batch-timeout"),
};

let currentValidation = { ok: false, errors: ["正在读取配置"] };
let busy = false;
let validationTimer = null;

function readForm() {
  return {
    schemaVersion: 1,
    profileName: fields.profileName.value,
    backend: fields.backend.value,
    modelPath: fields.modelPath.value,
    pythonPath: fields.pythonPath.value,
    timeout: fields.timeout.value === "" ? null : Number(fields.timeout.value),
    maxLength: fields.maxLength.value === "" ? null : Number(fields.maxLength.value),
    overlap: fields.overlap.value === "" ? null : Number(fields.overlap.value),
    batchTimeout: fields.batchTimeout.value === "" ? null : Number(fields.batchTimeout.value),
  };
}

function fillForm(config) {
  fields.profileName.value = config.profileName || "";
  fields.backend.value = config.backend || "local";
  fields.modelPath.value = config.modelPath || "";
  fields.pythonPath.value = config.pythonPath || "";
  fields.timeout.value = config.timeout ?? 5;
  fields.maxLength.value = config.maxLength ?? 384;
  fields.overlap.value = config.overlap ?? 64;
  fields.batchTimeout.value = config.batchTimeout ?? "";
  updateBackendMode();
}

function updateBackendMode() {
  const local = fields.backend.value === "local";
  $("local-fields").disabled = !local;
  $("parameter-fields").disabled = !local;
  $("backend-hint").textContent = local
    ? "严格本地模式：模型缺失、超时或坐标非法时失败关闭，不回退云端。"
    : "离线演示模式：只运行确定性过滤层，不加载 M，也不调用任何云端模型。";
}

function renderStatus(status) {
  if (!status) return;
  const labels = {
    stopped: "已停止",
    starting: "正在启动",
    running: "运行中",
    stopping: "正在停止",
    error: "需要处理",
  };
  $("status-text").textContent = labels[status.status] || status.status || "未知";
  $("status-dot").className = `status-dot ${status.status || ""}`;
  $("version").textContent = `v${status.version || "0.2.0"}`;
  const backendLabels = { local: "local · 本地 M", offline: "offline · 确定性层", live: "live · 外部进程" };
  $("status-backend").textContent = backendLabels[status.backend] || status.backend || "—";
  $("status-pid").textContent = status.pid
    ? `${status.pid}${status.managed ? " · 桌面壳管理" : ""}`
    : status.status === "running" ? "外部进程" : "—";
  $("status-config").textContent = status.configPath || "—";
  $("status-config").title = status.configPath || "";
  $("status-error").hidden = !status.lastError;
  $("status-error").textContent = status.lastError || "";
}

function renderValidation(result) {
  currentValidation = result;
  const badge = $("validation-badge");
  const list = $("validation-list");
  badge.className = `validation-badge ${result.ok ? "valid" : "invalid"}`;
  badge.textContent = result.ok ? "通过" : "未通过";
  list.replaceChildren();
  if (result.ok) {
    const checks = fields.backend.value === "local"
      ? ["配置结构与参数范围合法", "模型目录存在且可读", "Python 解释器存在且可执行"]
      : ["离线演示模式配置合法", "不会加载本地 M", "不会调用云端模型"];
    for (const text of checks) {
      const item = document.createElement("li");
      item.textContent = text;
      list.appendChild(item);
    }
  } else {
    for (const text of result.errors || ["配置无效"]) {
      const item = document.createElement("li");
      item.className = "error";
      item.textContent = text;
      list.appendChild(item);
    }
  }
  $("save-btn").disabled = busy || !result.ok;
}

function shellQuote(value) {
  const text = String(value);
  if (/^[A-Za-z0-9_./:@%+=,-]+$/.test(text)) return text;
  return `'${text.replace(/'/g, `'\\''`)}'`;
}

async function updatePreview() {
  const result = await api.previewArgs(readForm());
  $("command-preview").textContent = result.error
    ? result.error
    : `lesshell ${result.args.map(shellQuote).join(" ")}`;
}

async function validateNow() {
  try {
    renderValidation(await api.validateConfig(readForm()));
  } catch (error) {
    renderValidation({ ok: false, errors: [error.message] });
  }
}

function scheduleValidation() {
  clearTimeout(validationTimer);
  $("save-btn").disabled = true;
  validationTimer = setTimeout(async () => {
    await Promise.all([validateNow(), updatePreview()]);
  }, 140);
}

function setBusy(value, label) {
  busy = value;
  for (const field of Object.values(fields)) field.disabled = value;
  $("local-fields").disabled = value || fields.backend.value !== "local";
  $("parameter-fields").disabled = value || fields.backend.value !== "local";
  $("choose-model").disabled = value;
  $("choose-python").disabled = value;
  $("cancel-btn").disabled = value;
  $("close-btn").disabled = value;
  $("save-btn").disabled = value || !currentValidation.ok;
  $("save-btn").textContent = label || (value ? "处理中…" : "保存并重启");
}

function setMessage(text, kind = "") {
  const element = $("action-message");
  element.textContent = text;
  element.className = kind;
}

async function saveAndRestart() {
  if (busy) return;
  setMessage("正在检查配置…");
  const checked = await api.validateConfig(readForm());
  renderValidation(checked);
  if (!checked.ok) {
    setMessage("配置未通过检查，请修正标记的问题。", "error");
    return;
  }

  let savedPath = "";
  setBusy(true, "保存中…");
  try {
    savedPath = await api.saveConfig(readForm());
    setMessage("配置已保存，正在用新参数重启网关…");
    setBusy(true, "重启中…");
    await api.restartGateway();
    setMessage("配置已生效，网关已用新参数重启。", "success");
  } catch (error) {
    setMessage(savedPath
      ? `配置已保存，但网关重启失败：${error.message}`
      : `保存失败：${error.message}`, "error");
  } finally {
    setBusy(false);
    await validateNow();
  }
}

async function chooseModelFolder() {
  try {
    const result = await api.chooseModelFolder();
    if (!result.canceled && result.path) {
      fields.modelPath.value = result.path;
      scheduleValidation();
    }
  } catch (error) {
    setMessage(error.message, "error");
  }
}

async function choosePython() {
  try {
    const result = await api.choosePython();
    if (!result.canceled && result.path) {
      fields.pythonPath.value = result.path;
      scheduleValidation();
    }
  } catch (error) {
    setMessage(error.message, "error");
  }
}

async function init() {
  if (!api) {
    setMessage("桌面桥接不可用，请从 Less Shell 桌面工作台打开此页。", "error");
    return;
  }
  try {
    const loaded = await api.getConfig();
    fillForm(loaded.config);
    renderStatus(loaded.status);
    if (loaded.warning) setMessage(loaded.warning, "error");
    api.onStatus(renderStatus);
    await Promise.all([validateNow(), updatePreview(), api.getStatus().then(renderStatus)]);
  } catch (error) {
    renderValidation({ ok: false, errors: [error.message] });
    setMessage(error.message, "error");
  }
}

for (const field of Object.values(fields)) {
  field.addEventListener("input", () => {
    setMessage("修改后请保存并重启，新参数才会生效。");
    scheduleValidation();
  });
}
fields.backend.addEventListener("change", () => {
  updateBackendMode();
  scheduleValidation();
});
$("choose-model").addEventListener("click", chooseModelFolder);
$("choose-python").addEventListener("click", choosePython);
$("save-btn").addEventListener("click", saveAndRestart);
$("cancel-btn").addEventListener("click", () => api.close());
$("close-btn").addEventListener("click", () => api.close());
document.addEventListener("keydown", event => {
  if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
    event.preventDefault();
    saveAndRestart();
  }
});

init();
