#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""deployment/vbox/receiver.py — 在宿主机上接收客机（VirtualBox NAT 网关 10.0.2.2）上传的结果。

  GET  /ping                -> "pong"
  GET  /list                -> JSON 文件清单
  POST /upload/<name>       -> 保存 body 到 --out 目录（同名覆盖）

用法：
    python deployment/vbox/receiver.py --port 8099 --out logs/vbox/btagent-win11/guest-results
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional

_SAFE = re.compile(r"[^A-Za-z0-9._\-]+")


def log(msg: str, log_path: Optional[Path] = None) -> None:
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    if log_path:
        try:
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass


def make_handler(out_dir: Path, log_path: Optional[Path]):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _reply(self, code: int, body: bytes, ctype: str = "text/plain; charset=utf-8"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass

        def do_GET(self):  # noqa: N802
            if self.path.startswith("/ping"):
                log(f"GET /ping from {self.client_address[0]}", log_path)
                return self._reply(200, b"pong")
            if self.path.startswith("/list"):
                files = sorted(p.name for p in out_dir.glob("*") if p.is_file())
                return self._reply(200, json.dumps(files).encode("utf-8"), "application/json")
            return self._reply(404, b"not found")

        def do_POST(self):  # noqa: N802
            if not self.path.startswith("/upload/"):
                return self._reply(404, b"not found")
            name = _SAFE.sub("_", self.path[len("/upload/"):].split("?")[0])[:160] or "upload.bin"
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > 200 * 1024 * 1024:
                return self._reply(400, b"bad length")
            out_dir.mkdir(parents=True, exist_ok=True)
            remaining = length
            tmp = out_dir / (name + ".part")
            with open(tmp, "wb") as fh:
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    fh.write(chunk)
                    remaining -= len(chunk)
            tmp.replace(out_dir / name)
            log(f"POST /upload/{name} from {self.client_address[0]} bytes={length}", log_path)
            return self._reply(200, f"ok {name} {length}".encode())

        def log_message(self, fmt, *args):  # noqa: A003
            pass

    return Handler


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="客机结果上传接收器")
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--out", required=True)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--log", default=None)
    args = ap.parse_args(argv)
    out_dir = Path(args.out)
    if not out_dir.is_absolute():
        out_dir = Path(__file__).resolve().parents[2] / out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = Path(args.log) if args.log else (out_dir / "receiver.log")
    srv = ThreadingHTTPServer((args.bind, args.port), make_handler(out_dir, log_path))
    log(f"receiver listening on {args.bind}:{args.port} -> {out_dir}", log_path)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
