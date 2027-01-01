"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const {
  defaultConfig,
  validateConfig,
  saveConfig,
  loadConfig,
  buildGatewayArgs,
} = require("./config.cjs");

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lesshell-config-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const modelPath = path.join(root, "model");
  const pythonPath = path.join(root, "python");
  fs.mkdirSync(modelPath);
  fs.writeFileSync(path.join(modelPath, "model.safetensors"), "fixture");
  fs.writeFileSync(pythonPath, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  return { root, modelPath, pythonPath, target: path.join(root, "config.json") };
}

test("默认配置只选择本地 M", () => {
  const config = defaultConfig();
  assert.equal(config.schemaVersion, 1);
  assert.equal(config.backend, "local");
  assert.equal(config.maxLength, 384);
  assert.equal(config.overlap, 64);
  assert.equal(config.batchTimeout, null);
});

test("本地参数映射到现有 CLI，不添加云端选项", () => {
  const config = {
    ...defaultConfig(),
    backend: "local",
    modelPath: "/tmp/model with space",
    pythonPath: "/tmp/python",
    timeout: 7.5,
    maxLength: 512,
    overlap: 32,
    batchTimeout: 20,
  };
  assert.deepEqual(buildGatewayArgs(config), [
    "gateway", "--m-backend", "local",
    "--m-model-path", "/tmp/model with space",
    "--m-python", "/tmp/python",
    "--m-timeout", "7.5",
    "--m-max-length", "512",
    "--m-overlap", "32",
    "--m-batch-timeout", "20",
  ]);
});

test("离线模式不携带模型路径参数", () => {
  assert.deepEqual(buildGatewayArgs({ ...defaultConfig(), backend: "offline" }),
    ["gateway", "--m-backend", "offline"]);
});

test("拒绝云端后端与非法滑窗", () => {
  assert.equal(validateConfig({ ...defaultConfig(), backend: "cloud" }).ok, false);
  assert.equal(validateConfig({ ...defaultConfig(), maxLength: 64, overlap: 64 }).ok, false);
  assert.equal(validateConfig({ ...defaultConfig(), timeout: "" }).ok, false);
});

test("配置原子保存为 0600，并可重新读取", t => {
  const f = fixture(t);
  const config = { ...defaultConfig(), modelPath: f.modelPath, pythonPath: f.pythonPath, profileName: "测试档" };
  const written = saveConfig(config, f.target);
  assert.equal(written, f.target);
  assert.equal(fs.statSync(f.target).mode & 0o777, 0o600);
  assert.deepEqual(loadConfig(f.target), config);
});

test("缺失模型权重会报告错误", t => {
  const f = fixture(t);
  fs.unlinkSync(path.join(f.modelPath, "model.safetensors"));
  const local = { ...defaultConfig(), modelPath: f.modelPath, pythonPath: f.pythonPath };
  const result = validateConfig(local);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some(message => /model\.safetensors/.test(message)));
});

test("Python 缺少 M 依赖时会报告错误", t => {
  const f = fixture(t);
  fs.writeFileSync(f.pythonPath, "#!/bin/sh\nexit 1\n", { mode: 0o755 });
  const local = { ...defaultConfig(), modelPath: f.modelPath, pythonPath: f.pythonPath };
  const result = validateConfig(local);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some(message => /torch.*transformers/.test(message)));
});

test("缺失模型路径会报告错误，但离线模式允许保存", t => {
  const f = fixture(t);
  const local = { ...defaultConfig(), modelPath: path.join(f.root, "missing"), pythonPath: f.pythonPath };
  assert.equal(validateConfig(local).ok, false);
  const offline = { ...local, backend: "offline" };
  assert.equal(validateConfig(offline).ok, true);
  saveConfig(offline, f.target);
  assert.equal(loadConfig(f.target).backend, "offline");
});
