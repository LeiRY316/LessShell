"""本地 M 后端：通过隔离 worker 进程调用 v11 token classifier。

主项目保持零第三方依赖；torch/transformers 只存在于 ``m/.venv``。
worker 与主进程之间只传 JSON 行协议，模型输出仅含坐标、类别与引用，不回传原文。
任何加载、超时、超长或坐标错误在严格模式下都失败关闭。
"""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import select
import signal
import subprocess
import threading
from typing import Any

ALLOWED_SPAN_KINDS = frozenset({"cred_trigger", "cred_value", "unresolved_reference"})
WORKER_STATUSES = frozenset({
    "ok", "input_too_long", "invalid_spans", "worker_error", "worker_protocol",
})
HERE = Path(__file__).resolve().parent


def _find_m_root() -> Path:
    """优先使用仓库内 m/，兼容旧 M/ 目录与环境变量覆盖。"""
    explicit = os.environ.get("LESSHELL_M_ROOT")
    if explicit:
        return Path(explicit).expanduser().resolve()
    for parent in HERE.parents:
        for name in ("m", "M"):
            candidate = parent / name
            if (candidate / "src" / "m_data").is_dir():
                return candidate
    return HERE.parent / "m"


M_ROOT = _find_m_root()
DEFAULT_MODEL_PATH = M_ROOT / "models" / "mdeberta-baseline-sgd-weighted-20261222-v11"
DEFAULT_PYTHON_PATH = M_ROOT / ".venv" / "bin" / "python"
DEFAULT_WORKER_PATH = M_ROOT / "scripts" / "local_m_worker.py"


class MUnavailable(RuntimeError):
    """本地 M 不可用；消息只含安全状态码，不含观测原文或异常文本。"""

    def __init__(self, status: str):
        self.status = status
        super().__init__("local M unavailable: " + status)


def validate_runtime_spans(text: str, spans: Any) -> list[dict[str, Any]]:
    """校验 worker 返回的运行时 span 契约，返回规范化副本。"""

    if not isinstance(text, str) or not isinstance(spans, list):
        raise ValueError("spans must be a list")
    normalized: list[dict[str, Any]] = []
    ids: set[int] = set()
    trigger_ids: set[int] = set()
    for span in spans:
        if not isinstance(span, dict):
            raise ValueError("span must be an object")
        span_id = span.get("id")
        start = span.get("start")
        end = span.get("end")
        kind = span.get("kind")
        if not isinstance(span_id, int) or isinstance(span_id, bool) or span_id < 1:
            raise ValueError("invalid span id")
        if span_id in ids:
            raise ValueError("duplicate span id")
        ids.add(span_id)
        if not isinstance(start, int) or isinstance(start, bool):
            raise ValueError("invalid span start")
        if not isinstance(end, int) or isinstance(end, bool):
            raise ValueError("invalid span end")
        if not (0 <= start < end <= len(text)):
            raise ValueError("span out of range")
        if kind not in ALLOWED_SPAN_KINDS:
            raise ValueError("invalid span kind")
        item: dict[str, Any] = {"id": span_id, "start": start, "end": end, "kind": kind}
        if kind == "cred_value":
            trigger_id = span.get("trigger_id")
            if not isinstance(trigger_id, int) or isinstance(trigger_id, bool):
                raise ValueError("cred_value requires trigger_id")
            item["trigger_id"] = trigger_id
        elif "trigger_id" in span:
            raise ValueError("only cred_value may carry trigger_id")
        if kind == "cred_trigger":
            trigger_ids.add(span_id)
        normalized.append(item)

    for span in normalized:
        if span["kind"] == "cred_value" and span["trigger_id"] not in trigger_ids:
            raise ValueError("dangling trigger_id")
    ordered = sorted(normalized, key=lambda item: (item["start"], item["end"]))
    for previous, current in zip(ordered, ordered[1:]):
        if current["start"] < previous["end"]:
            raise ValueError("overlapping spans")
    return normalized


class LocalM:
    """本地 v11 + R+E 后端。严格失败时由 pipeline 升级为整条观测拒绝。"""

    name = "local"
    fail_closed = True

    def __init__(
        self,
        model_path: str | os.PathLike[str] = DEFAULT_MODEL_PATH,
        python_path: str | os.PathLike[str] = DEFAULT_PYTHON_PATH,
        worker_path: str | os.PathLike[str] = DEFAULT_WORKER_PATH,
        timeout: float = 5.0,
        startup_timeout: float = 120.0,
        max_length: int = 384,
        overlap: int = 64,
        max_input_bytes: int = 32768,
        batch_timeout: float | None = None,
    ) -> None:
        self.model_path = str(Path(model_path).expanduser().resolve())
        # Python 路径保留 venv 符号链接本身；resolve() 会绕过 venv 的 site-packages。
        self.python_path = str(Path(python_path).expanduser().absolute())
        self.worker_path = str(Path(worker_path).expanduser().resolve())
        self.timeout = float(timeout)
        self.startup_timeout = float(startup_timeout)
        self.max_length = int(max_length)
        self.overlap = int(overlap)
        self.max_input_bytes = int(max_input_bytes)
        self.batch_timeout = None if batch_timeout is None else float(batch_timeout)
        if self.timeout <= 0 or self.startup_timeout <= 0:
            raise ValueError("timeouts must be positive")
        if self.batch_timeout is not None and self.batch_timeout <= 0:
            raise ValueError("batch_timeout must be positive")
        if self.max_length <= 1 or self.max_input_bytes <= 0:
            raise ValueError("max_length and max_input_bytes must be positive")
        if not (0 <= self.overlap < self.max_length):
            raise ValueError("overlap must be between 0 and max_length-1")
        self.last_status = "not_started"
        self._proc: subprocess.Popen[str] | None = None
        self._lock = threading.Lock()
        self._request_id = 0

    @classmethod
    def from_env(cls) -> "LocalM":
        def _float(name: str, default: float) -> float:
            try:
                return float(os.environ.get(name, default))
            except (TypeError, ValueError):
                return default

        def _int(name: str, default: int) -> int:
            try:
                return int(os.environ.get(name, default))
            except (TypeError, ValueError):
                return default

        def _optional_float(name: str) -> float | None:
            value = os.environ.get(name)
            if value is None or not value.strip():
                return None
            try:
                return float(value)
            except ValueError:
                return None

        return cls(
            model_path=os.environ.get("M_MODEL_PATH", DEFAULT_MODEL_PATH),
            python_path=os.environ.get("M_LOCAL_PYTHON", DEFAULT_PYTHON_PATH),
            worker_path=os.environ.get("M_LOCAL_WORKER", DEFAULT_WORKER_PATH),
            timeout=_float("M_LOCAL_TIMEOUT", 5.0),
            startup_timeout=_float("M_LOCAL_STARTUP_TIMEOUT", 120.0),
            max_length=_int("M_LOCAL_MAX_LENGTH", 384),
            overlap=_int("M_LOCAL_OVERLAP", 64),
            max_input_bytes=_int("M_LOCAL_MAX_INPUT_BYTES", 32768),
            batch_timeout=_optional_float("M_LOCAL_BATCH_TIMEOUT"),
        )

    def _invalidate_worker(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        try:
            proc.wait(timeout=2)
        except (subprocess.TimeoutExpired, OSError):
            pass
        for stream in (proc.stdin, proc.stdout):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass

    def close(self) -> None:
        with self._lock:
            self._invalidate_worker()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:  # noqa: BLE001 - __del__ 不能向外抛异常
            pass

    def _readline(self, timeout: float) -> dict[str, Any]:
        proc = self._proc
        if proc is None or proc.stdout is None:
            raise MUnavailable("worker_missing")
        ready, _, _ = select.select([proc.stdout], [], [], timeout)
        if not ready:
            raise MUnavailable("timeout")
        line = proc.stdout.readline()
        if not line:
            raise MUnavailable("worker_exited")
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            raise MUnavailable("worker_protocol") from None
        if not isinstance(payload, dict):
            raise MUnavailable("worker_protocol")
        return payload

    def _ensure_worker(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            return
        self._invalidate_worker()
        if not os.path.isfile(self.python_path):
            self.last_status = "python_missing"
            raise MUnavailable(self.last_status)
        if not os.path.isfile(self.worker_path):
            self.last_status = "worker_missing"
            raise MUnavailable(self.last_status)
        if not os.path.isfile(os.path.join(self.model_path, "config.json")):
            self.last_status = "model_missing"
            raise MUnavailable(self.last_status)
        env = dict(os.environ)
        env.update({
            "HF_HUB_OFFLINE": "1",
            "TRANSFORMERS_OFFLINE": "1",
            "TOKENIZERS_PARALLELISM": "false",
            "PYTHONUNBUFFERED": "1",
        })
        try:
            self._proc = subprocess.Popen(
                [self.python_path, "-I", self.worker_path,
                 "--model", self.model_path,
                 "--max-length", str(self.max_length),
                 "--overlap", str(self.overlap),
                 "--max-input-bytes", str(self.max_input_bytes),
                 "--scheme", "BIO"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                bufsize=1,
                env=env,
                start_new_session=True,
            )
        except OSError:
            self._proc = None
            self.last_status = "worker_start_failed"
            raise MUnavailable(self.last_status) from None
        try:
            ready = self._readline(self.startup_timeout)
        except Exception:
            self._invalidate_worker()
            raise
        if ready.get("status") != "ready":
            status = str(ready.get("status", "worker_start_failed"))
            self._invalidate_worker()
            self.last_status = status if status in {
                "model_missing", "model_load_failed", "worker_protocol"
            } else "worker_start_failed"
            raise MUnavailable(self.last_status)
        self.last_status = "ready"

    def _request(self, payload: dict[str, Any], timeout: float | None = None) -> dict[str, Any]:
        read_timeout = self.timeout if timeout is None else float(timeout)
        with self._lock:
            try:
                self._ensure_worker()
                self._request_id += 1
                request_id = self._request_id
                assert self._proc is not None and self._proc.stdin is not None
                self._proc.stdin.write(json.dumps(
                    {"id": request_id, **payload}, ensure_ascii=False) + "\n")
                self._proc.stdin.flush()
                response = self._readline(read_timeout)
            except MUnavailable as exc:
                self.last_status = exc.status
                if exc.status in {"timeout", "worker_exited", "worker_protocol",
                                  "worker_missing", "worker_start_failed"}:
                    self._invalidate_worker()
                raise
            except (BrokenPipeError, OSError):
                self.last_status = "worker_io"
                self._invalidate_worker()
                raise MUnavailable(self.last_status) from None
            if response.get("id") != request_id:
                self.last_status = "worker_protocol"
                self._invalidate_worker()
                raise MUnavailable(self.last_status)
            status = str(response.get("status", "worker_protocol"))
            if status not in WORKER_STATUSES:
                status = "worker_protocol"
                self.last_status = status
                self._invalidate_worker()
                raise MUnavailable(status)
            if status != "ok":
                self.last_status = status
                if status in ("worker_error", "worker_protocol"):
                    self._invalidate_worker()
                raise MUnavailable(status)
            return response

    def propose_spans(self, raw: str) -> list[dict[str, Any]]:
        """返回带坐标与引用的 span；不返回 span 原文。"""

        if not isinstance(raw, str):
            self.last_status = "invalid_input"
            raise MUnavailable(self.last_status)
        if raw == "":
            self.last_status = "ok"
            return []
        if len(raw.encode("utf-8")) > self.max_input_bytes:
            self.last_status = "input_too_long"
            raise MUnavailable(self.last_status)
        response = self._request({"text": raw})
        try:
            spans = validate_runtime_spans(raw, response.get("spans"))
        except (TypeError, ValueError):
            self.last_status = "invalid_spans"
            raise MUnavailable(self.last_status) from None
        self.last_status = "ok"
        return spans

    def _timeout_for_batch(self, size: int) -> float:
        if self.batch_timeout is not None:
            return self.batch_timeout
        # 短文本批量共享一次 forward；长文本滑窗仍逐条处理。按每 4 条一个
        # 单条预算放大，避免小批量被单条 timeout 误杀，同时不无限线性增长。
        return self.timeout * max(1, math.ceil(size / 4))

    def propose_batch(self, texts: list[str]) -> list[list[dict[str, Any]]]:
        """批量返回 span；任一元素失败则整批失败关闭。"""

        if not isinstance(texts, list) or any(not isinstance(t, str) for t in texts):
            self.last_status = "invalid_input"
            raise MUnavailable(self.last_status)
        if not texts:
            self.last_status = "ok"
            return []
        for text in texts:
            if len(text.encode("utf-8")) > self.max_input_bytes:
                self.last_status = "input_too_long"
                raise MUnavailable(self.last_status)
        response = self._request({"texts": texts}, timeout=self._timeout_for_batch(len(texts)))
        results = response.get("results")
        if not isinstance(results, list) or len(results) != len(texts):
            self.last_status = "worker_protocol"
            raise MUnavailable(self.last_status)
        output: list[list[dict[str, Any]]] = []
        for index, (text, result) in enumerate(zip(texts, results)):
            if not isinstance(result, dict) or result.get("index") != index:
                self.last_status = "worker_protocol"
                raise MUnavailable(self.last_status)
            status = str(result.get("status", "worker_protocol"))
            if status != "ok":
                self.last_status = status if status in WORKER_STATUSES else "worker_protocol"
                raise MUnavailable(self.last_status)
            try:
                output.append(validate_runtime_spans(text, result.get("spans")))
            except (TypeError, ValueError):
                self.last_status = "invalid_spans"
                raise MUnavailable(self.last_status) from None
        self.last_status = "ok"
        return output

    def propose(self, raw: str):
        spans = self.propose_spans(raw)
        proposals: list[tuple[str, str]] = []
        for span in spans:
            if span["kind"] not in ("cred_value", "unresolved_reference"):
                continue
            value = raw[span["start"]:span["end"]]
            if value:
                proposals.append((value, "cred"))
        return proposals, []

    def admit(self, values):
        # L4 仍由主项目现有确定性/实验路径承担；本地 M 不访问网络。
        return None
