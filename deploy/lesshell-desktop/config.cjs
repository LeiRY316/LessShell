"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const SCHEMA_VERSION = 1;
const DEFAULT_PROFILE_NAME = "本地 M · 默认";

function isDirectory(target) {
  try {
    return fs.statSync(target).isDirectory();
  } catch {
    return false;
  }
}

function isFile(target) {
  try {
    return fs.statSync(target).isFile();
  } catch {
    return false;
  }
}

function pythonHasMDeps(pythonPath) {
  const code = "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('torch') and importlib.util.find_spec('transformers') else 1)";
  const result = spawnSync(pythonPath, ["-I", "-c", code], {
    timeout: 10000,
    encoding: "utf8",
  });
  return result.status === 0;
}

function dataDir() {
  return path.join(os.homedir(), ".local/share/lesshell-desktop");
}

function findMRoot() {
  const explicit = process.env.LESSHELL_M_ROOT;
  if (explicit) return path.resolve(expandHome(explicit));

  const candidates = [
    process.env.LESSHELL_REPO ? path.resolve(expandHome(process.env.LESSHELL_REPO)) : null,
    path.resolve(__dirname, "../.."),
    dataDir(),
  ].filter(Boolean);
  const hasMSource = root => ["m", "M"].some(name =>
    isDirectory(path.join(root, name, "src", "m_data")));
  const mName = root => isDirectory(path.join(root, "m", "src", "m_data")) ? "m" : "M";
  for (const root of candidates) {
    if (hasMSource(root)) return path.join(root, mName(root));
  }
  for (let current = __dirname; ; current = path.dirname(current)) {
    if (hasMSource(current)) return path.join(current, mName(current));
    if (path.dirname(current) === current) break;
  }
  return path.join(dataDir(), "m");
}

function expandHome(value) {
  const text = String(value || "").trim();
  if (text === "~") return os.homedir();
  if (text.startsWith("~/")) return path.join(os.homedir(), text.slice(2));
  return text;
}

function defaultConfig() {
  const mRoot = findMRoot();
  const sourcePython = path.join(mRoot, ".venv/bin/python");
  const pythonPath = process.env.LESSHELL_M_PYTHON
    ? path.resolve(expandHome(process.env.LESSHELL_M_PYTHON))
    : isFile(sourcePython) ? sourcePython : path.join(dataDir(), "venv/bin/python");
  return {
    schemaVersion: SCHEMA_VERSION,
    profileName: DEFAULT_PROFILE_NAME,
    backend: "local",
    modelPath: path.join(mRoot, "models/mdeberta-baseline-sgd-weighted-20261222-v11"),
    pythonPath,
    timeout: 5,
    maxLength: 384,
    overlap: 64,
    batchTimeout: null,
  };
}

function configDir() {
  const explicit = process.env.LESSHELL_DESKTOP_CONFIG_DIR;
  if (explicit) return path.resolve(expandHome(explicit));
  const xdg = process.env.XDG_CONFIG_HOME;
  return path.join(xdg ? path.resolve(expandHome(xdg)) : path.join(os.homedir(), ".config"),
    "lesshell-desktop");
}

function configPath() {
  return path.join(configDir(), "config.json");
}

function numberValue(value, fallback, label, errors, { integer = false, min = -Infinity, max = Infinity } = {}) {
  if (value === undefined || value === null || value === "") return fallback;
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || (integer && !Number.isInteger(parsed)) || parsed < min || parsed > max) {
    errors.push(`${label}必须是${integer ? "整数" : "数字"}，且范围为 ${min}–${max}`);
    return fallback;
  }
  return parsed;
}

function normalizeConfig(input) {
  const errors = [];
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { config: defaultConfig(), errors: ["配置必须是 JSON 对象"] };
  }
  const defaults = defaultConfig();
  const schemaVersion = Number(input.schemaVersion ?? defaults.schemaVersion);
  if (schemaVersion !== SCHEMA_VERSION) errors.push(`不支持的配置版本：${input.schemaVersion}`);

  const profileName = String(input.profileName ?? defaults.profileName).trim();
  if (!profileName) errors.push("配置名称不能为空");
  if (profileName.length > 60) errors.push("配置名称不能超过 60 个字符");

  const backend = String(input.backend ?? defaults.backend).trim();
  if (!["local", "offline"].includes(backend)) {
    errors.push("M 后端只能是 local 或 offline；桌面版不提供云端后端");
  }

  const rawModelPath = expandHome(input.modelPath ?? defaults.modelPath);
  const rawPythonPath = expandHome(input.pythonPath ?? defaults.pythonPath);
  if (!rawModelPath) errors.push("模型目录不能为空");
  if (!rawPythonPath) errors.push("Python 解释器不能为空");
  const modelPath = rawModelPath ? path.resolve(rawModelPath) : "";
  const pythonPath = rawPythonPath ? path.resolve(rawPythonPath) : "";
  if (modelPath.includes("\0") || pythonPath.includes("\0")) errors.push("模型路径包含非法字符");

  for (const [key, label] of [["timeout", "单次推理超时"], ["maxLength", "滑窗上限"], ["overlap", "滑窗重叠"]]) {
    if (input[key] === null || input[key] === "") errors.push(`${label}不能为空`);
  }
  const timeout = numberValue(input.timeout, defaults.timeout, "单次推理超时", errors,
    { min: 0.1, max: 300 });
  const maxLength = numberValue(input.maxLength, defaults.maxLength, "滑窗上限", errors,
    { integer: true, min: 2, max: 8192 });
  const overlap = numberValue(input.overlap, defaults.overlap, "滑窗重叠", errors,
    { integer: true, min: 0, max: 8191 });
  if (overlap >= maxLength) errors.push("滑窗重叠必须小于滑窗上限");
  const batchTimeout = input.batchTimeout === undefined || input.batchTimeout === null ||
    input.batchTimeout === ""
    ? null
    : numberValue(input.batchTimeout, null, "批量推理超时", errors, { min: 0.1, max: 3600 });

  return {
    errors,
    config: {
      schemaVersion: SCHEMA_VERSION,
      profileName,
      backend,
      modelPath,
      pythonPath,
      timeout,
      maxLength,
      overlap,
      batchTimeout,
    },
  };
}

function validateConfig(input, { checkPaths = true } = {}) {
  const normalized = normalizeConfig(input);
  const errors = [...normalized.errors];
  const config = normalized.config;
  if (errors.length === 0 && checkPaths && config.backend === "local") {
    if (!isDirectory(config.modelPath)) {
      errors.push(`模型目录不存在：${config.modelPath}`);
    } else if (!isFile(path.join(config.modelPath, "model.safetensors"))) {
      errors.push(`模型权重不存在：${path.join(config.modelPath, "model.safetensors")}`);
    }
    if (!isFile(config.pythonPath)) {
      errors.push(`Python 解释器不存在：${config.pythonPath}`);
    } else {
      try {
        fs.accessSync(config.pythonPath, fs.constants.X_OK);
        if (!pythonHasMDeps(config.pythonPath)) {
          errors.push("Python 缺少 torch/transformers；请运行 install.sh --with-m cpu 或 --with-m cuda128");
        }
      } catch {
        errors.push(`Python 解释器不可执行：${config.pythonPath}`);
      }
    }
  }
  return { ok: errors.length === 0, errors };
}

function loadConfigWithWarning(targetPath = configPath()) {
  if (!fs.existsSync(targetPath)) return { config: defaultConfig(), warning: null };
  try {
    const raw = JSON.parse(fs.readFileSync(targetPath, "utf8"));
    const normalized = normalizeConfig(raw);
    if (normalized.errors.length) {
      return {
        config: defaultConfig(),
        warning: `配置无效，已使用默认值：${normalized.errors.join("；")}`,
      };
    }
    const checked = validateConfig(normalized.config);
    return {
      config: normalized.config,
      warning: checked.ok ? null : checked.errors.join("；"),
    };
  } catch (error) {
    return {
      config: defaultConfig(),
      warning: `无法读取配置，已使用默认值：${error.message}`,
    };
  }
}

function loadConfig(targetPath = configPath()) {
  return loadConfigWithWarning(targetPath).config;
}

function saveConfig(input, targetPath = configPath()) {
  const normalized = normalizeConfig(input);
  const checked = validateConfig(normalized.config);
  if (!checked.ok) {
    const error = new Error(checked.errors.join("；"));
    error.code = "INVALID_CONFIG";
    error.details = checked;
    throw error;
  }
  const directory = path.dirname(targetPath);
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const temporary = path.join(directory, `.config.json.${process.pid}.${Date.now()}.tmp`);
  let fd;
  try {
    fd = fs.openSync(temporary, "wx", 0o600);
    fs.writeFileSync(fd, `${JSON.stringify(normalized.config, null, 2)}\n`, "utf8");
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(temporary, targetPath);
    fs.chmodSync(targetPath, 0o600);
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* 已关闭 */ }
    }
    try { fs.unlinkSync(temporary); } catch { /* 已重命名 */ }
  }
  return targetPath;
}

function buildGatewayArgs(input) {
  const normalized = normalizeConfig(input);
  const checked = validateConfig(normalized.config, { checkPaths: false });
  if (!checked.ok) {
    const error = new Error(checked.errors.join("；"));
    error.code = "INVALID_CONFIG";
    error.details = checked;
    throw error;
  }
  const config = normalized.config;
  const args = ["gateway", "--m-backend", config.backend];
  if (config.backend === "local") {
    args.push(
      "--m-model-path", config.modelPath,
      "--m-python", config.pythonPath,
      "--m-timeout", String(config.timeout),
      "--m-max-length", String(config.maxLength),
      "--m-overlap", String(config.overlap),
    );
    if (config.batchTimeout !== null) {
      args.push("--m-batch-timeout", String(config.batchTimeout));
    }
  }
  return args;
}

module.exports = {
  SCHEMA_VERSION,
  configDir,
  configPath,
  defaultConfig,
  expandHome,
  findMRoot,
  loadConfig,
  loadConfigWithWarning,
  normalizeConfig,
  saveConfig,
  validateConfig,
  buildGatewayArgs,
};
