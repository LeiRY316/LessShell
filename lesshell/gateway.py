"""A-网关：OpenAI 兼容的最小透传，遮住用户粘贴的内容。

作用：证明「唯一出口」——除了 exec，用户直接粘进来的东西也必须过 A。
"""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

import rules

AUDIT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "runtime", "gateway_audit.jsonl")


class Gateway:
    def __init__(self, table, target="chat"):
        self.table = table
        self.target = target

    def mask_messages(self, messages):
        masked = []
        facts = []
        for message in messages:
            content = message.get("content")
            if isinstance(content, str):
                text, found = rules.mask_text(content, self.table, self.target)
                facts.extend(found)
                masked.append({**message, "content": text})
            else:
                masked.append(message)
        return masked, facts


def stub_provider(messages):
    return {
        "id": "chatcmpl-stub",
        "object": "chat.completion",
        "model": "stub",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "[stub] 收到 %d 条消息，没有看到真值。" % len(messages)},
            "finish_reason": "stop",
        }],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }


def serve(gateway: Gateway, port=8788):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length) or b"{}")
            messages, facts = gateway.mask_messages(payload.get("messages", []))
            with open(AUDIT, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"path": self.path, "facts": len(facts),
                                     "symbols": [f["symbol"] for f in facts]}, ensure_ascii=False) + "\n")
            body = json.dumps(stub_provider(messages), ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    print("gateway listening on http://127.0.0.1:%d/v1" % port)
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
