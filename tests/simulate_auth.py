#!/usr/bin/env python3
"""Send one synthetic auth.jsp request to a local listener for capture testing.

The request uses the fixed synthetic account and key from tests/test_provision.py.
It is not a real account and is not accepted by any operator service.  Bind a
local listener and run the capture tool on the loopback interface with
--epg 127.0.0.1:33200, then run this helper.
"""

from __future__ import annotations

import argparse
import importlib.util
import socket
import sys
import threading
from pathlib import Path

FIXTURE = Path(__file__).resolve().with_name("test_provision.py")


def load_fixture():
    spec = importlib.util.spec_from_file_location("provision_fixture", FIXTURE)
    module = importlib.util.module_from_spec(spec)
    sys.modules["provision_fixture"] = module
    spec.loader.exec_module(module)
    return module


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="本地监听地址，默认 127.0.0.1")
    parser.add_argument("--port", type=int, default=33200, help="本地监听端口，默认 33200")
    args = parser.parse_args()
    fixture = load_fixture()
    request = fixture.http_request()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((args.host, args.port))
    server.listen(1)
    server.settimeout(30)
    print(f"模拟鉴权包将发往 {args.host}:{args.port}（仅合成测试数据）", flush=True)

    client_error: list[BaseException] = []

    def send() -> None:
        try:
            with socket.create_connection((args.host, args.port), timeout=10) as sock:
                sock.sendall(request)
                sock.shutdown(socket.SHUT_WR)
                while sock.recv(4096):
                    pass
        except BaseException as exc:  # surfaced after the server accepts
            client_error.append(exc)

    thread = threading.Thread(target=send, daemon=True)
    thread.start()
    try:
        conn, address = server.accept()
        with conn:
            conn.settimeout(5)
            received = bytearray()
            while b"\r\n\r\n" not in received or b"\r\n\r\n" in received and b"&StbIP=" not in received:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                received.extend(chunk)
                if len(received) > 32 * 1024:
                    break
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
    finally:
        server.close()
        thread.join(timeout=2)
    if client_error:
        print(f"发送失败：{client_error[0]}", file=sys.stderr)
        return 1
    print("已发送模拟 auth.jsp 请求。", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
