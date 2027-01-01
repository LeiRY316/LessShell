# Less Shell

Less Shell 是一个面向 Agent Loop 的数据隔离层：模型 B 只能发送命令并接触符号与投影；本机信任域 A 持有真值、执行命令、完成脱敏与审计。项目包含确定性过滤、本地语义模型 M、L4 准入、复核闸、OpenAI 兼容网关、MCP 工具口和 Electron 操作员工作台。

```text
DSH / Agent
  → Less Shell 网关
  → 确定性层 → pre-M 屏蔽 → 本地 M → L4 → 复核闸
  → 符号与结构化投影
  → B
```

## 仓库内容

- `lesshell/`：核心运行包、网关、MCP、桌面控制台与公开回归测试。
- `deploy/lesshell-desktop/`：Electron 桌面壳、本地 M 配置与设置页。
- `deploy/hosts/dsh/`：DSH 会话适配器和收口 patch。
- `m/`：本地 M 训练/推理代码、v11 最终训练数据、模型配置与 tokenizer。
- `m/models/mdeberta-baseline-sgd-weighted-20261222-v11/`：v11 模型配置、tokenizer、训练报告和校验清单；权重通过 Release 下载。

仓库不包含历史文档、演示资产、运行时、密钥、session 日志或 captured 真值样本。

## 安装

核心运行包零第三方依赖：

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
lesshell doctor
```

源码形态也可以直接运行：

```bash
python3 lesshell/cli.py doctor
python3 lesshell/verify.py
```

## 启动网关

```bash
lesshell gateway --runtime ./runtime
```

- 数据面：`127.0.0.1:8799`
- 操作员台：`127.0.0.1:8800`
- 默认只使用确定性层；本地 M 必须显式选择 `--m-backend local`。
- 上游模型路由在 `lesshell/upstreams.toml`，只保存密钥环境变量名，不保存密钥值。

## 本地 M

### 安装推理环境

以下命令用于源码仓库直接运行本地 M；桌面安装后的环境请使用本文「桌面工作台」中的 `--with-m` 命令。

```bash
python3 -m venv m/.venv
# CPU：无需 CUDA
m/.venv/bin/pip install torch --index-url https://download.pytorch.org/whl/cpu
# 或 CUDA 12.8（按本机驱动选择对应索引）
# m/.venv/bin/pip install torch --index-url https://download.pytorch.org/whl/cu128
m/.venv/bin/pip install -r m/requirements.txt
```

本地 M 支持 CPU 与 CUDA；CPU 可用但推理更慢，建议显式提高 `--m-timeout` / `--m-batch-timeout`。模型约 556 MB（530 MiB），训练环境使用 CUDA；实际显存/内存需求取决于批次与滑窗长度。

### 下载 v11 权重

权重不进入 Git 历史。将 Release 中的 `model.safetensors` 下载到模型目录：

```bash
python3 m/scripts/download_model.py \
  --url https://github.com/LeiRY316/LessShell/releases/download/v0.2.0/model.safetensors
```

也可设置 `LESSHELL_MODEL_URL` 后省略 `--url`。下载脚本会校验文件大小与 SHA-256；清单见 `m/models/mdeberta-baseline-sgd-weighted-20261222-v11/manifest.json`。

### 使用本地 M

```bash
lesshell gateway --m-backend local --runtime ./runtime
```

默认模型目录为 `m/models/mdeberta-baseline-sgd-weighted-20261222-v11`，默认 worker 为 `m/scripts/local_m_worker.py`，默认 Python 为 `m/.venv/bin/python`。可通过 `--m-model-path`、`--m-python`、`--m-timeout`、`--m-max-length`、`--m-overlap` 和 `--m-batch-timeout` 覆盖。

严格本地模式下，模型缺失、超时、超长或坐标非法会失败关闭；不会回退云端，也不会发送未检查原文。

## 训练数据

`m/data/processed/v11-train-candidate/` 包含最终候选：

- `train.jsonl`：3500 条；
- `validation.jsonl`：500 条；
- `blind.jsonl`：300 条；
- `reserve.jsonl`：200 条。

数据为项目自产合成数据，所有凭据均为虚构值。来源与准入级别记录在 `m/data/provenance/sources.json`，split 账本在 `m/data/splits/v11-train-candidate-ledger.json`。评测集、测试集和门禁数据不得加入训练集。

当前 v11 的 `training_report.json` 只包含 validation 指标；blind 人工复核与 reserve 正式评测尚未形成发布结论，因此不应把 validation 数字当作完整独立验收结果。

## 桌面工作台

```bash
./deploy/lesshell-desktop/install.sh
~/.local/bin/lesshell-desktop
```

桌面壳默认不启动网关；确认配置后点击「启动网关」显式启用。模型设置保存在 `~/.config/lesshell-desktop/config.json`，只支持 `local` 和 `offline`，不提供云端 M 或自动回退。

安装脚本默认只安装核心 CLI 与桌面壳，并把 M 运行时代码与模型配置暂存到 `~/.local/share/lesshell-desktop/m`。若需要桌面本地 M，显式选择 CPU 或 CUDA 12.8 推理依赖：

```bash
./deploy/lesshell-desktop/install.sh --with-m cpu
# 或 CUDA 12.8：
# ./deploy/lesshell-desktop/install.sh --with-m cuda128
```

然后下载权重到桌面实际读取的目录：

```bash
python3 "$HOME/.local/share/lesshell-desktop/m/scripts/download_model.py" \
  --model-dir "$HOME/.local/share/lesshell-desktop/m/models/mdeberta-baseline-sgd-weighted-20261222-v11"
```

桌面启动器会自动设置 `LESSHELL_M_ROOT=~/.local/share/lesshell-desktop/m`，配置默认使用 `~/.local/share/lesshell-desktop/venv/bin/python`，无需手动设置 `LESSHELL_M_PYTHON`。Electron 仍是系统依赖，可用 `LESSHELL_ELECTRON_BIN` 指定；`LESSHELL_RUNTIME` 用于与 DSH 共享 runtime，未设置时使用 `~/.local/share/lesshell-desktop/runtime`。

## DSH 适配

DSH patch 位于 `deploy/hosts/dsh/`。运行时设置：

```bash
export LESSHELL_REPO=/path/to/LessShell
export LESSHELL_RUNTIME=/path/to/runtime
export LESSHELL_PYTHON=/path/to/python3
export LESSHELL_SECRET=/replace/with/local/secret
```

`lesshell gateway` 与 `lesshell mcp` 都会读取 `LESSHELL_RUNTIME`；两者必须指向同一目录。`LESSHELL_SECRET` 是 DSH transport session 与跨进程符号表的显式共享密钥，生产环境必须设置。未设置时核心进程只会在各自 runtime 下生成 0600 的随机 `secret.key`，但 DSH session-client 仍要求显式密钥。

收口 profile 使用 `transport` session 和 `read-only` 工具策略。桌面壳不会接管或停止由其他进程管理的网关。

MCP 操作员通道（`lesshell mcp --console-port ...`）默认把随机 token 写入 `runtime/console_token.json`（`0600`）；调用 `/table`、`/edit`、`/sanitize` 时需携带 `X-Lesshell-Operator-Token`。也可用 `LESSHELL_CONSOLE_TOKEN` 或 `--console-token` 显式指定。

## 验证

```bash
python3 lesshell/verify.py
node --test deploy/lesshell-desktop/test.mjs deploy/lesshell-desktop/config.test.cjs
PYTHONPATH=m/src python3 -m unittest discover -s m/tests
```

公开回归仅使用合成夹具，不包含 captured 真值样本。M 测试需要安装 `m/requirements.txt`。

## 安全边界

- B 收到的每个字节都来自 A 的投影。
- B 没有符号到真值的接口；操作员解引用必须显式并留痕。
- `exec` 使用纯 argv，不使用 `shell=True`。
- 审计失败时成功观测失败关闭。
- 本地 M 只返回坐标、类别和引用，不回传原文。
- 操作员 HTTP 接口只绑回环，并要求随机 token；状态变更接口同时校验 `Host`、`Origin` 与 JSON `Content-Type`。
- 未设置 `VAULT_PASS` 时 vault 以明文 JSON 保存（文件权限 `0600`）；静态加密依赖系统 `openssl`。审计、会话与 MCP 日志也统一收紧为 `0600`。
- `pass-through` 默认只记录出网哈希、字节与模式，不保存完整请求体；确需完整留档时显式设置 `LESSHELL_AUDIT_PASS_THROUGH_BODY=1` 或 `--audit-pass-through-body`。
- 出网白名单当前是策略与审计，不是 `netns`/`iptables` 级网络隔离；多用户或远程部署必须额外提供访问控制与传输层安全。
- 不要提交 `runtime/`、`.env`、密钥、session 日志或模型权重。

## 支持范围

当前主要支持 **Linux + DSH**。核心包要求 Python >= 3.11；桌面壳面向 Linux 桌面，Electron 与 `lesshell` 可分别通过 `LESSHELL_ELECTRON_BIN`、`LESSHELL_BIN` 或 `PATH` 配置。macOS 与 Windows 尚未作为正式支持目标。

## 许可

代码、合成训练数据与 v11 模型权重按 [Apache-2.0](LICENSE) 发布。基础模型 `microsoft/mDeBERTa-v3-base` 的版权与许可说明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)，其上游许可继续适用。
