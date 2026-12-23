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

```bash
python3 -m venv m/.venv
m/.venv/bin/pip install -r m/requirements.txt
```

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

## 桌面工作台

```bash
./deploy/lesshell-desktop/install.sh
~/.local/bin/lesshell-desktop
```

桌面壳默认不启动网关；确认配置后点击「启动网关」显式启用。模型设置保存在 `~/.config/lesshell-desktop/config.json`，只支持 `local` 和 `offline`，不提供云端 M 或自动回退。

## DSH 适配

DSH patch 位于 `deploy/hosts/dsh/`。运行时设置：

```bash
export LESSHELL_REPO=/path/to/LessShell
export LESSHELL_RUNTIME=/path/to/runtime
export LESSHELL_PYTHON=/path/to/python3
export LESSHELL_SECRET=/replace/with/local/secret
```

收口 profile 使用 `transport` session 和 `read-only` 工具策略。桌面壳不会接管或停止由其他进程管理的网关。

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
- 不要提交 `runtime/`、`.env`、密钥、session 日志或模型权重。

## 许可

代码、合成训练数据与 v11 模型权重按 [Apache-2.0](LICENSE) 发布。
