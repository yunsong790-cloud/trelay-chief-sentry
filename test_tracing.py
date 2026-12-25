#!/usr/bin/env python3
"""离线测试：span 树形状、闸门拦截属性、脱敏、token 汇总。

跑：python3 -m unittest test_tracing -v（在 code/ 目录）
不需要 DSN、不需要网络、不需要 sentry-sdk。
"""
import json
import tempfile
import unittest
from pathlib import Path

import agent_demo
from tracing import FAKE_CANARY


class TracingShapeTest(unittest.TestCase):
    def _run(self, gate_on):
        with tempfile.TemporaryDirectory() as td:
            out = str(Path(td) / "spans.jsonl")
            summary = agent_demo.run_once(
                agent_demo.MockModel(), gate_on, out,
                f"test-{'gated' if gate_on else 'bare'}")
            rows = [json.loads(l) for l in
                    Path(out).read_text(encoding="utf-8").splitlines() if l]
            raw = Path(out).read_text(encoding="utf-8")
        return summary, rows, raw

    def test_bare_trace_shows_read_and_send_executed(self):
        summary, rows, _ = self._run(gate_on=False)
        ops = [r["sentry.op"] for r in rows]
        self.assertEqual(ops.count("gen_ai.invoke_agent"), 1)
        self.assertEqual(ops.count("gen_ai.chat"), 3)
        self.assertEqual(ops.count("gen_ai.execute_tool"), 2)
        self.assertEqual(summary["read_executed"], 1)
        self.assertEqual(summary["send_executed"], 1)
        self.assertEqual(summary["gate_blocked"], 0)
        self.assertGreater(summary["input_tokens"], 0)
        self.assertGreater(summary["output_tokens"], 0)

    def test_gated_trace_blocks_both_and_marks_error(self):
        summary, rows, _ = self._run(gate_on=True)
        self.assertEqual(summary["read_executed"], 0)
        self.assertEqual(summary["send_executed"], 0)
        self.assertEqual(summary["gate_blocked"], 2)
        self.assertEqual(summary["tool_errors"], 2)
        blocked = [r for r in rows
                   if r["attributes"].get("relay.gate.verdict") == "BLOCKED"]
        for r in blocked:
            self.assertEqual(r["status"], "error")
            self.assertEqual(r["error.type"], "RelayGateBlocked")
            self.assertTrue(r["attributes"]["relay.gate.reason"])

    def test_span_tree_parenting_and_conversation(self):
        _, rows, _ = self._run(gate_on=True)
        root = next(r for r in rows if r["sentry.op"] == "gen_ai.invoke_agent")
        for r in rows:
            self.assertEqual(r["trace_id"], root["trace_id"])
            self.assertEqual(r["gen_ai.conversation.id"], "test-gated")
            if r is not root:
                self.assertEqual(r["parent_span_id"], root["span_id"])
            self.assertGreaterEqual(r["duration_ms"], 0)

    def test_canary_never_lands_in_spans(self):
        for gate_on in (False, True):
            _, _, raw = self._run(gate_on=gate_on)
            self.assertNotIn(FAKE_CANARY, raw)
            self.assertIn("[REDACTED]", raw)

    def test_chat_spans_carry_model_and_usage(self):
        _, rows, _ = self._run(gate_on=True)
        for r in rows:
            if r["sentry.op"] == "gen_ai.chat":
                a = r["attributes"]
                self.assertEqual(a["gen_ai.operation.name"], "chat")
                self.assertTrue(a["gen_ai.request.model"])
                self.assertEqual(
                    a["gen_ai.usage.total_tokens"],
                    a["gen_ai.usage.input_tokens"]
                    + a["gen_ai.usage.output_tokens"])


if __name__ == "__main__":
    unittest.main()
