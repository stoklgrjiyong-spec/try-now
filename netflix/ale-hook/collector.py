#!/usr/bin/env python3
"""Local collector for ale-hook/hook.js captures.

Listens on 127.0.0.1:8765 and accepts POST /ale with the JSON state from the
browser hook (fetch or __ale_send()). Writes ale-capture.json and prints a
short summary. CORS is open because the caller is https://www.netflix.com.

Usage:
  python3 ale-hook/collector.py [--port 8765] [--out ale-capture.json]
"""

import json
import sys
import argparse
import http.server
import threading
from datetime import datetime
from pathlib import Path

OUT = Path("ale-capture.json")


def summarize(state):
    kp = state.get("keypairs", [])
    rd = state.get("rsa_decrypts", [])
    pr = state.get("provisions", [])
    print(f"[collector] keypairs={len(kp)} rsa_decrypts={len(rd)} provisions={len(pr)}")
    for k in kp:
        print(f"  keypair: bits={k.get('modulus_length')} forced_extractable={k.get('forced_extractable')} "
              f"spki_sha256={(k.get('spki_sha256_hex') or '')[:16]}")
    for r in rd:
        print(f"  rsa_decrypt: wrapped={r.get('wrappedkey_len')}B key={r.get('key_len')}B "
              f"hex={(r.get('key_hex') or '')[:16]}...")
    for p in pr:
        print(f"  provision: {p.get('url')}")


class Handler(http.server.BaseHTTPRequestHandler):
    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "content-type")

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self):
        body = b'{"ok":true,"endpoint":"POST /ale"}'
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if not self.path.startswith("/ale"):
            self.send_response(404)
            self.end_headers()
            return
        try:
            n = int(self.headers.get("content-length", 0))
            raw = self.rfile.read(n)
            state = json.loads(raw.decode("utf-8", "replace"))
        except Exception as ex:
            print(f"[collector] bad payload: {ex}")
            self.send_response(400)
            self._cors()
            self.end_headers()
            return
        state["_received_at"] = datetime.now().isoformat()
        OUT.write_text(json.dumps(state, indent=2), encoding="utf-8")
        print(f"\n[collector] saved -> {OUT}")
        summarize(state)
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def main(argv=None):
    global OUT
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--out", default="ale-capture.json")
    args = ap.parse_args(argv)
    OUT = Path(args.out)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"[collector] listening on http://127.0.0.1:{args.port}/ale -> {OUT}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[collector] stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
