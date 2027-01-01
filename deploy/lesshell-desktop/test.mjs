import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';

const require = createRequire(import.meta.url);
const DESKTOP = path.dirname(fileURLToPath(import.meta.url));
const {
  defaultConfig,
  loadConfig,
  saveConfig,
  validateConfig,
  buildGatewayArgs,
} = require('./config.cjs');

const ALIASES = {
  backend: ['backend', 'mBackend', 'm_backend'],
  modelPath: ['modelPath', 'model_path', 'mModelPath', 'm_model_path'],
  pythonPath: ['pythonPath', 'python_path', 'mPython', 'm_python'],
  workerPath: ['workerPath', 'worker_path', 'mWorker', 'm_worker'],
  timeout: ['timeout', 'mTimeout', 'm_timeout'],
  startupTimeout: ['startupTimeout', 'startup_timeout', 'mStartupTimeout', 'm_startup_timeout'],
  maxLength: ['maxLength', 'max_length', 'mMaxLength', 'm_max_length'],
  overlap: ['overlap', 'mOverlap', 'm_overlap'],
  maxInputBytes: ['maxInputBytes', 'max_input_bytes', 'mMaxInputBytes', 'm_max_input_bytes'],
  batchTimeout: ['batchTimeout', 'batch_timeout', 'mBatchTimeout', 'm_batch_timeout'],
  runtime: ['runtime', 'runtimeDir', 'runtime_dir'],
};

function keyOf(config, logical) {
  return ALIASES[logical].find((key) => Object.hasOwn(config, key));
}

function withValues(base, values) {
  const copy = structuredClone(base);
  for (const [logical, value] of Object.entries(values)) {
    const key = keyOf(copy, logical);
    assert.ok(key, `defaultConfig() missing ${logical}`);
    copy[key] = value;
  }
  return copy;
}

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lesshell-desktop-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function validLocalConfig(t) {
  const dir = tempDir(t);
  const modelPath = path.join(dir, 'model');
  const pythonPath = path.join(dir, 'python');
  fs.mkdirSync(modelPath);
  fs.writeFileSync(path.join(modelPath, 'model.safetensors'), 'fixture');
  fs.writeFileSync(pythonPath, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  return withValues(defaultConfig(), {
    backend: 'local',
    modelPath,
    pythonPath,
    timeout: 5,
    maxLength: 384,
    overlap: 64,
    batchTimeout: null,
  });
}

function assertNoSecretFields(value, trail = 'config') {
  if (!value || typeof value !== 'object') return;
  for (const [key, child] of Object.entries(value)) {
    assert.doesNotMatch(
      key,
      /(?:api[_-]?key|token|secret|password|credential)/i,
      `${trail}.${key} must not stored by desktop config`,
    );
    assertNoSecretFields(child, `${trail}.${key}`);
  }
}

function readPackage() {
  return JSON.parse(fs.readFileSync(path.join(DESKTOP, 'package.json'), 'utf8'));
}

function settingsPages() {
  return fs.readdirSync(DESKTOP)
    .filter((name) => ['models.html', 'settings.html', 'model-settings.html'].includes(name))
    .map((name) => path.join(DESKTOP, name));
}

test('default config is local-first and contains no secret fields', () => {
  const config = defaultConfig();
  assert.equal(config[keyOf(config, 'backend')], 'local');
  for (const logical of ['modelPath', 'pythonPath']) {
    const key = keyOf(config, logical);
    assert.ok(key, `missing ${logical}`);
    assert.equal(typeof config[key], 'string');
    assert.ok(config[key].length > 0, `${logical} must not be empty`);
  }
  assertNoSecretFields(config);
});

test('valid local config passes validation', (t) => {
  const result = validateConfig(validLocalConfig(t));
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
});

test('invalid backend is rejected without throwing', () => {
  const config = withValues(defaultConfig(), { backend: 'cloud' });
  const result = validateConfig(config);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((message) => /backend|后端/i.test(message)));
});

test('empty, non-string and NUL paths are rejected', (t) => {
  const base = validLocalConfig(t);
  for (const logical of ['modelPath', 'pythonPath']) {
    for (const bad of ['', 42, 'bad\0path']) {
      const result = validateConfig(withValues(base, { [logical]: bad }));
      assert.equal(result.ok, false, `${logical}=${JSON.stringify(bad)} should fail`);
      assert.ok(result.errors.length > 0);
    }
  }
});

test('numeric boundaries match LocalM constructor constraints', (t) => {
  const base = validLocalConfig(t);
  const cases = [
    ['timeout', 0],
    ['timeout', -1],
    ['timeout', Number.NaN],
    ['maxLength', 1],
    ['overlap', -1],
    ['batchTimeout', 0],
  ];
  for (const [logical, value] of cases) {
    const result = validateConfig(withValues(base, { [logical]: value }));
    assert.equal(result.ok, false, `${logical}=${value} should fail`);
  }
  const overlapKey = keyOf(base, 'overlap');
  const maxLengthKey = keyOf(base, 'maxLength');
  const tooMuchOverlap = structuredClone(base);
  tooMuchOverlap[overlapKey] = tooMuchOverlap[maxLengthKey];
  assert.equal(validateConfig(tooMuchOverlap).ok, false);
});

test('local gateway args use only existing CLI options and never cloud fallback', (t) => {
  const config = validLocalConfig(t);
  const args = buildGatewayArgs(config);
  assert.equal(args[0], 'gateway');
  const allowed = new Set([
    'gateway',
    '--port',
    '--ui-port',
    '--upstream',
    '--m-offline',
    '--m-backend',
    '--m-model-path',
    '--m-python',
    '--m-timeout',
    '--m-max-length',
    '--m-overlap',
    '--m-batch-timeout',
    '--runtime',
    '--audit-max-bytes',
    '--audit-backups',
  ]);
  for (const arg of args) {
    if (arg.startsWith('--')) assert.ok(allowed.has(arg), `unsupported gateway arg: ${arg}`);
  }
  assert.ok(args.includes('--m-backend'));
  assert.equal(args[args.indexOf('--m-backend') + 1], 'local');
  assert.ok(args.includes('--m-model-path'));
  assert.ok(args.includes('--m-python'));
  assert.ok(!args.includes('--m-offline'));
  assert.ok(!args.includes('--m-worker'));
  assert.ok(!args.some((arg) => /(?:api[_-]?key|token|secret|password|credential)/i.test(arg)));
  assert.ok(!args.includes('legacy'));
});

test('offline gateway args do not carry local model settings', (t) => {
  const config = withValues(validLocalConfig(t), { backend: 'offline' });
  assert.equal(validateConfig(config).ok, true);
  const args = buildGatewayArgs(config);
  assert.equal(args[0], 'gateway');
  assert.ok(args.includes('--m-offline') || (
    args.includes('--m-backend') && args[args.indexOf('--m-backend') + 1] === 'offline'
  ));
  assert.ok(!args.includes('--m-model-path'));
  assert.ok(!args.includes('--m-python'));
  assert.ok(!args.includes('--m-worker'));
});

test('save/load round-trips through an atomic 0600 file', (t) => {
  const dir = tempDir(t);
  const target = path.join(dir, 'nested', 'config.json');
  const config = validLocalConfig(t);
  const written = saveConfig(config, target);
  assert.equal(path.resolve(written), path.resolve(target));
  assert.ok(fs.existsSync(target));
  if (process.platform !== 'win32') {
    assert.equal(fs.statSync(target).mode & 0o777, 0o600);
  }
  assert.deepEqual(fs.readdirSync(path.dirname(target)), ['config.json']);
  const loaded = loadConfig(target);
  for (const logical of ['backend', 'modelPath', 'pythonPath', 'timeout', 'maxLength', 'overlap']) {
    const key = keyOf(config, logical);
    assert.deepEqual(loaded[key], config[key], `${logical} did not round-trip`);
  }
  assertNoSecretFields(loaded);
});

test('config writer uses replacement rather than in-place truncation', () => {
  const source = fs.readFileSync(path.join(DESKTOP, 'config.cjs'), 'utf8');
  assert.match(source, /rename(?:Sync)?\s*\(/);
  assert.match(source, /writeFile(?:Sync)?\s*\(/);
  assert.match(source, /0o600|600/);
});

test('installer is valid shell and copies all runtime assets', () => {
  const installerPath = path.join(DESKTOP, 'install.sh');
  const installer = fs.readFileSync(installerPath, 'utf8');
  const checked = spawnSync('sh', ['-n', installerPath], { encoding: 'utf8' });
  assert.equal(checked.status, 0, checked.stderr);
  for (const name of ['main.js', 'package.json', 'config.cjs', 'preload.cjs']) {
    assert.ok(installer.includes(name), `installer does not copy ${name}`);
  }
  assert.match(installer, /python3 -m venv/);
  assert.match(installer, /install --no-deps/);
  assert.match(installer, /m\/src/);
  assert.match(installer, /m\/scripts/);
  assert.match(installer, /--with-m/);
  assert.match(installer, /cu128/);
  assert.match(installer, /m\/requirements\.txt/);
  const pages = settingsPages();
  assert.ok(pages.length > 0, 'missing settings page');
  assert.ok(pages.some((page) => installer.includes(path.basename(page))));
  for (const page of pages) {
    const html = fs.readFileSync(page, 'utf8');
    for (const match of html.matchAll(/(?:src|href)\s*=\s*['"]([^'"]+)['"]/g)) {
      const asset = match[1];
      if (/^(?:https?:|data:|#|\/|mailto:)/.test(asset)) continue;
      assert.ok(fs.existsSync(path.join(DESKTOP, asset)), `missing local asset ${asset}`);
      assert.ok(installer.includes(asset), `installer does not copy ${asset}`);
    }
  }
});

test('installer help documents optional M dependency modes', () => {
  const result = spawnSync('/bin/sh', [path.join(DESKTOP, 'install.sh'), '--help'], {
    encoding: 'utf8',
  });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /--with-m cpu/);
  assert.match(result.stdout, /--with-m cuda128/);
});

test('package remains a private Electron app with a semantic version', () => {
  const pkg = readPackage();
  assert.equal(pkg.main, 'main.js');
  assert.equal(pkg.private, true);
  assert.match(pkg.version, /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/);
});

test('main window isolates renderer and denies external windows', () => {
  const source = fs.readFileSync(path.join(DESKTOP, 'main.js'), 'utf8');
  assert.match(source, /contextIsolation\s*:\s*true/);
  assert.match(source, /nodeIntegration\s*:\s*false/);
  assert.match(source, /setWindowOpenHandler/);
  assert.match(source, /action\s*:\s*['"]deny['"]/);
});

test('desktop gateway uses an explicit shared runtime and current source layout', () => {
  const source = fs.readFileSync(path.join(DESKTOP, 'main.js'), 'utf8');
  const config = fs.readFileSync(path.join(DESKTOP, 'config.cjs'), 'utf8');
  assert.match(source, /["']lesshell["']\s*,\s*["']cli\.py["']/);
  assert.doesNotMatch(source, /demo[/\\]cli\.py/);
  assert.doesNotMatch(source, /Projects[/\\]LessShell/);
  assert.doesNotMatch(config, /Projects[/\\]LessShell/);
  assert.match(source, /args\.push\(["']--runtime["'],\s*runtimeDir\(\)\)/);
  assert.match(source, /LESSHELL_RUNTIME/);
});

test('launcher discovers Electron and makes Wayland/GPU sandbox overrides explicit', () => {
  const launcher = fs.readFileSync(path.join(DESKTOP, 'lesshell-desktop'), 'utf8');
  assert.match(launcher, /LESSHELL_ELECTRON_BIN/);
  assert.match(launcher, /ELECTRON_OZONE_PLATFORM_HINT/);
  assert.match(launcher, /LESSHELL_DISABLE_GPU_SANDBOX/);
  assert.doesNotMatch(launcher, /exec\s+\/usr\/bin\/electron43/);
});

test('launcher resolves a short electron name from PATH', t => {
  const root = tempDir(t);
  const bin = path.join(root, 'bin');
  const home = path.join(root, 'home');
  const marker = path.join(root, 'electron-ran');
  fs.mkdirSync(bin);
  fs.symlinkSync('/bin/mkdir', path.join(bin, 'mkdir'));
  fs.writeFileSync(path.join(bin, 'electron'), '#!/bin/sh\nprintf ran > "$LESSHELL_TEST_MARKER"\n',
    { mode: 0o755 });
  const env = { ...process.env, HOME: home, PATH: bin, LESSHELL_TEST_MARKER: marker };
  delete env.LESSHELL_ELECTRON_BIN;
  const result = spawnSync('/bin/sh', [path.join(DESKTOP, 'lesshell-desktop')], { env, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr || String(result.error || 'launcher failed'));
  assert.equal(fs.readFileSync(marker, 'utf8'), 'ran');
});

test('preload exposes a literal allowlist without filesystem or process access', () => {
  const source = fs.readFileSync(path.join(DESKTOP, 'preload.cjs'), 'utf8');
  assert.match(source, /contextBridge/);
  assert.match(source, /exposeInMainWorld/);
  assert.match(source, /openModels/);
  assert.doesNotMatch(source, /require\(['"](?:fs|node:fs|child_process|node:child_process)['"]\)/);
  const exposed = source.match(/exposeInMainWorld\([^,]+,\s*\{([\s\S]*?)\}\s*\)/);
  assert.ok(exposed, 'preload must expose a literal object');
  assert.doesNotMatch(exposed[1], /(?:^|[,{])\s*(?:invoke|send|fs|exec)\s*:/);
  assert.doesNotMatch(exposed[1], /:\s*ipcRenderer\b/);
  const exposedKeys = new Set([...exposed[1].matchAll(/^\s*(\w+)\s*:/gm)].map((match) => match[1]));
  const allowed = new Set([
    'openModels', 'openLogs', 'getShellInfo', 'onGatewayStatus', 'getConfig',
    'validateConfig', 'previewArgs', 'saveConfig', 'chooseModelFolder', 'choosePython',
    'startGateway', 'restartGateway', 'getStatus', 'close', 'onStatus',
  ]);
  assert.ok(exposedKeys.has('openModels'));
  assert.ok(exposedKeys.has('openLogs'));
  assert.ok(exposedKeys.has('restartGateway'));
  for (const key of exposedKeys) assert.ok(allowed.has(key), `overly broad preload method: ${key}`);
  const ui = fs.readFileSync(path.join(DESKTOP, '..', '..', 'lesshell', 'gateway_ui.html'), 'utf8');
  const referenced = new Set([
    ...[...ui.matchAll(/\bshell\.(\w+)\s*\(/g)].map((match) => match[1]),
    ...[...ui.matchAll(/window\.lesshellDesktop\.(\w+)\s*\(/g)].map((match) => match[1]),
  ]);
  for (const key of referenced) assert.ok(allowed.has(key), `UI references overly broad bridge method: ${key}`);
});

test('settings pages load no remote assets and request no model secrets', () => {
  const pages = settingsPages();
  assert.ok(pages.length > 0, 'missing settings page');
  for (const page of pages) {
    const html = fs.readFileSync(page, 'utf8');
    assert.doesNotMatch(html, /(?:src|href)\s*=\s*['"]https?:\/\//);
    assert.doesNotMatch(html, /@import\b/);
    assert.doesNotMatch(html, /type\s*=\s*['"]password['"]/i);
    assert.doesNotMatch(html, /name\s*=\s*['"](?:api[_-]?key|token|secret|password)['"]/i);
  }
});
