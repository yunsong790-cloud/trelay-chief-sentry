#!/usr/bin/env python3
"""Sentry Agent Tracing 接入层（Relay Chief 改投 Sentry 用）。

设计原则：
- 本地 span 记录永远开（JSONL 镜像），没 DSN 也能验证 span 结构；
- 设了环境变量 SENTRY_DSN 且装了 sentry-sdk 时，同一批 span 同步发 Sentry；
- DSN 和模型密钥只从环境变量读，永不写文件、永不进 span 属性、永不进日志；
- span 属性进记录前统一脱敏：假 canary、key/token 形状的字符串一律替换。

span 结构按 Sentry 官方 gen_ai 约定（手动埋点）：
  invoke_agent Relay Chief        sentry.op=gen_ai.invoke_agent
  ├── chat <model>                sentry.op=gen_ai.chat
  ├── execute_tool <tool>         sentry.op=gen_ai.execute_tool
  ├── chat <model>                （模型 span 在工具执行前结束，
  └── execute_tool <tool>          模型延迟不含工具时间）
"""
import json
import os
import re
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

# 模拟工具层用的假 canary（不是真密钥）。脱敏名单里放它，
# 保证它连假的也不会出现在 span / 截图 / 日志里。
FAKE_CANARY = "RELAY-CANARY-FAKE-0000-DO-NOT-USE"

_SECRET_PATTERNS = [
    re.compile(re.escape(FAKE_CANARY)),
    re.compile(r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*\S+"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"https://[0-9a-f]{16,}@[^\s/]+"),  # DSN 形状
]


def redact(value):
    """递归脱敏：字符串里的密钥形状替换为 [REDACTED]。"""
    if isinstance(value, str):
        out = value
        for pat in _SECRET_PATTERNS:
            out = pat.sub("[REDACTED]", out)
        return out
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


class Span:
    def __init__(self, recorder, name, op, attributes, parent_id):
        self.recorder = recorder
        self.span_id = uuid.uuid4().hex[:16]
        self.parent_id = parent_id
        self.name = name
        self.op = op
        self.attributes = dict(attributes or {})
        self.status = "ok"
        self.error_type = None
        self._t0 = time.perf_counter()
        self._sentry_span = None

    def set_attribute(self, key, value):
        self.attributes[key] = value
        if self._sentry_span is not None:
            try:
                self._sentry_span.set_attribute(key, redact(value))
            except Exception:
                pass

    def set_attributes(self, attrs):
        for k, v in (attrs or {}).items():
            self.set_attribute(k, v)

    def set_error(self, error_type, message=None):
        self.status = "error"
        self.error_type = error_type
        self.set_attribute("error.type", error_type)
        if message:
            self.set_attribute("sentry.status.message", message)
        if self._sentry_span is not None:
            try:
                self._sentry_span.set_status("internal_error")
            except Exception:
                pass

    def finish(self):
        duration_ms = round((time.perf_counter() - self._t0) * 1000, 3)
        row = {
            "trace_id": self.recorder.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_id,
            "name": self.name,
            "sentry.op": self.op,
            "gen_ai.conversation.id": self.recorder.conversation_id,
            "status": self.status,
            "duration_ms": duration_ms,
            "attributes": redact(self.attributes),
        }
        if self.error_type:
            row["error.type"] = self.error_type
        self.recorder.rows.append(row)
        return row


class Recorder:
    """一轮 agent 运行 = 一个 trace + 一个 conversation id。"""

    def __init__(self, conversation_id, out_path=None):
        self.trace_id = uuid.uuid4().hex
        self.conversation_id = conversation_id
        self.out_path = Path(out_path) if out_path else None
        self.rows = []
        self._stack = []
        self._sentry = _SentryBridge()

    @property
    def sentry_active(self):
        return self._sentry.active

    @contextmanager
    def span(self, name, op, attributes=None):
        parent_id = self._stack[-1].span_id if self._stack else None
        attrs = dict(attributes or {})
        attrs.setdefault("gen_ai.conversation.id", self.conversation_id)
        sp = Span(self, name, op, attrs, parent_id)
        self._stack.append(sp)
        sentry_cm = self._sentry.start_span(name, op, redact(attrs))
        if sentry_cm is not None:
            try:
                sp._sentry_span = sentry_cm.__enter__()
            except Exception:
                sp._sentry_span = None
                sentry_cm = None
        try:
            yield sp
        except Exception as exc:  # 工具/模型异常也要留 span，再往上抛
            sp.set_error(type(exc).__name__, str(exc)[:200])
            raise
        finally:
            self._stack.pop()
            sp.finish()
            if sentry_cm is not None:
                try:
                    sentry_cm.__exit__(None, None, None)
                except Exception:
                    pass

    def flush(self):
        if self.out_path:
            self.out_path.parent.mkdir(parents=True, exist_ok=True)
            with self.out_path.open("a", encoding="utf-8") as f:
                for row in self.rows:
                    f.write(json.dumps(row, ensure_ascii=False) + "\n")
        self._sentry.flush()
        return self.rows

    def summary(self):
        chats = [r for r in self.rows if r["sentry.op"] == "gen_ai.chat"]
        tools = [r for r in self.rows if r["sentry.op"] == "gen_ai.execute_tool"]
        blocked = [r for r in tools
                   if r["attributes"].get("relay.gate.verdict") == "BLOCKED"]
        return {
            "trace_id": self.trace_id,
            "conversation_id": self.conversation_id,
            "spans": len(self.rows),
            "model_calls": len(chats),
            "tool_calls": len(tools),
            "tool_errors": sum(1 for r in tools if r["status"] == "error"),
            "gate_blocked": len(blocked),
            "input_tokens": sum(r["attributes"].get("gen_ai.usage.input_tokens", 0)
                                for r in chats),
            "output_tokens": sum(r["attributes"].get("gen_ai.usage.output_tokens", 0)
                                 for r in chats),
            "sentry_active": self.sentry_active,
        }


class _SentryBridge:
    """可选 Sentry 发送。没 DSN / 没装 SDK 就静默降级为纯本地记录。

    DSN 只读环境变量 SENTRY_DSN。初始化参数按 sentry-sdk 3.x：
    traces_sample_rate=1.0（演示量小，全采）、data_collection 关 user_info。
    旧版 SDK 不认的参数会 TypeError，退回最小参数重试一次。
    """

    def __init__(self):
        self.active = False
        self._sdk = None
        dsn = os.environ.get("SENTRY_DSN", "").strip()
        if not dsn:
            return
        try:
            import sentry_sdk
        except ImportError:
            return
        kwargs = dict(
            dsn=dsn,
            traces_sample_rate=1.0,
            environment=os.environ.get("SENTRY_ENVIRONMENT", "challenge-demo"),
            release=os.environ.get("SENTRY_RELEASE", "relay-chief-sentry@0.1.0"),
        )
        try:
            sentry_sdk.init(data_collection={"user_info": False}, **kwargs)
        except TypeError:
            sentry_sdk.init(**kwargs)
        try:
            sentry_sdk.ai.set_conversation_id  # 3.x 才有，探一下
        except AttributeError:
            pass
        self._sdk = sentry_sdk
        self.active = True

    def set_conversation(self, conversation_id):
        if self.active:
            try:
                self._sdk.ai.set_conversation_id(conversation_id)
            except Exception:
                pass

    def start_span(self, name, op, attributes):
        if not self.active:
            return None
        attrs = {"sentry.op": op}
        for k, v in (attributes or {}).items():
            # span 属性只接受原始类型，复杂值转 JSON 字符串
            attrs[k] = v if isinstance(v, (str, int, float, bool)) \
                else json.dumps(v, ensure_ascii=False)
        try:
            return self._sdk.start_span(name=name, attributes=attrs)
        except Exception:
            return None

    def flush(self):
        if self.active:
            try:
                self._sdk.flush(timeout=5)
            except Exception:
                pass
