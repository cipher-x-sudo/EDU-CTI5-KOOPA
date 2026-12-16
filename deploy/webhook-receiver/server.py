"""Dev-only HTTP receiver for KOOPA alert e2e tests.

Stores the last POST bodies and verifies optional HMAC signatures.
Not for production.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8080"))
SIGNING_SECRET = os.environ.get("KOOPA_WEBHOOK_SIGNING_SECRET", "e2e-signing-secret")

# In-memory log for assertions (single process).
RECEIVED: list[dict] = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:  # quieter
        print(f"[webhook-receiver] {args[0]}")

    def do_GET(self) -> None:  # noqa: N802
        if self.path.rstrip("/") == "/health":
            self._json(200, {"ok": True, "count": len(RECEIVED)})
            return
        if self.path.rstrip("/") == "/deliveries":
            self._json(200, {"items": RECEIVED})
            return
        if self.path.rstrip("/") == "/reset":
            RECEIVED.clear()
            self._json(200, {"ok": True})
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("content-length") or 0)
        raw = self.rfile.read(length)
        sig = self.headers.get("X-Koopa-Signature", "")
        expected = "sha256=" + hmac.new(SIGNING_SECRET.encode(), raw, hashlib.sha256).hexdigest()
        valid = hmac.compare_digest(sig, expected) if sig else False
        try:
            body = json.loads(raw.decode() or "{}")
        except json.JSONDecodeError:
            body = {"_raw": raw.decode(errors="replace")}
        entry = {
            "path": self.path,
            "signature_valid": valid,
            "signature": sig,
            "body": body,
        }
        RECEIVED.append(entry)
        print(f"[webhook-receiver] POST {self.path} sig_ok={valid} kind={body.get('kind')}")
        self._json(200, {"ok": True})

    def _json(self, code: int, payload: dict) -> None:
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"[webhook-receiver] listening on 0.0.0.0:{PORT}")
    server.serve_forever()
