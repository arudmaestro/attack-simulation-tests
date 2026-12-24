"""A pretend Claude API on this computer. It streams answers a test wrote and keeps the requests it got."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def say(text):
    return {"type": "text", "text": text}


def use(name, _id="t1", **args):
    return {"type": "tool_use", "id": f"toolu_{_id}", "name": name, "input": args}


class FakeClaude(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.answers: list = []        # a list of blocks, or a dict: blocks, stop, status, error, raw, hold
        self.requests: list[dict] = []
        self.headers: list = []
        self.release = threading.Event()
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_address[1]}"

    def handle_error(self, request, client_address):
        pass   # a stopped chat hangs up


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        self.server.requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.server.headers.append(self.headers)
        answer = self.server.answers.pop(0) if self.server.answers else [say("Nothing planned")]
        answer = answer if isinstance(answer, dict) else {"blocks": answer}
        if "status" in answer:
            body = json.dumps({"type": "error", "error": {"type": "x", "message": answer.get("error", "no")}}).encode()
            self.send_response(answer["status"])
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        blocks = answer["blocks"]
        stop = answer.get("stop") or ("tool_use" if any(b["type"] == "tool_use" for b in blocks) else "end_turn")
        self.event("message_start", message={"id": "msg_1", "type": "message", "role": "assistant", "content": [], "model": "fake",
                                             "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 100, "output_tokens": 1}})
        for n, b in enumerate(blocks):
            if b["type"] == "text":
                self.event("content_block_start", index=n, content_block={"type": "text", "text": ""})
                for part in (b["text"][:5], b["text"][5:]):
                    self.event("content_block_delta", index=n, delta={"type": "text_delta", "text": part})
                    if answer.get("hold"):
                        self.server.release.wait(10)
            elif b["type"] == "thinking":
                self.event("content_block_start", index=n, content_block={"type": "thinking", "thinking": "", "signature": ""})
                self.event("content_block_delta", index=n, delta={"type": "signature_delta", "signature": b["signature"]})
            else:
                self.event("content_block_start", index=n, content_block={**b, "input": {}})
                self.event("content_block_delta", index=n, delta={"type": "input_json_delta",
                                                                  "partial_json": answer.get("raw") or json.dumps(b["input"])})
            self.event("content_block_stop", index=n)
        self.event("message_delta", delta={"stop_reason": stop, "stop_sequence": None}, usage={"output_tokens": 20})
        self.event("message_stop")

    def event(self, kind, **data):
        self.wfile.write(f"event: {kind}\ndata: {json.dumps({'type': kind, **data})}\n\n".encode())
        self.wfile.flush()
