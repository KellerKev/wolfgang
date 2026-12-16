"""Egress proxy: allowlist semantics + live CONNECT allow/deny over loopback."""
import socket
import threading
import time

from wolfgang.sandbox.proxy import host_allowed, serve


def test_host_allowed_exact_and_wildcard():
    allow = ["api.anthropic.com", "*.github.com"]
    assert host_allowed("api.anthropic.com", allow)
    assert host_allowed("API.ANTHROPIC.COM.", allow)
    assert not host_allowed("evil-api.anthropic.com.attacker.io", allow)
    assert not host_allowed("anthropic.com", allow)
    assert host_allowed("github.com", allow)          # bare suffix
    assert host_allowed("raw.github.com", allow)      # subdomain
    assert not host_allowed("github.com.evil.io", allow)
    assert not host_allowed("anything", [])


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _start_proxy(allowlist):
    port = _free_port()
    t = threading.Thread(target=serve, args=(port, allowlist), daemon=True)
    t.start()
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return port
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("proxy did not start")


def _connect_via(proxy_port: int, target: str) -> bytes:
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    resp = s.recv(4096)
    s.close()
    return resp


def test_connect_denied_for_unlisted_host():
    port = _start_proxy(["allowed.example"])
    resp = _connect_via(port, "evil.example:443")
    assert b"403" in resp


def test_connect_allowed_tunnels_to_upstream():
    # Local echo "upstream" stands in for the internet.
    upstream = socket.socket()
    upstream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    upstream.bind(("127.0.0.1", 0))
    upstream.listen(1)
    up_port = upstream.getsockname()[1]

    def echo_once():
        conn, _ = upstream.accept()
        data = conn.recv(1024)
        conn.sendall(b"echo:" + data)
        conn.close()

    threading.Thread(target=echo_once, daemon=True).start()

    port = _start_proxy(["127.0.0.1"])
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(f"CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\n\r\n".encode())
    resp = s.recv(1024)
    assert b"200 Connection Established" in resp
    s.sendall(b"ping")
    assert s.recv(1024) == b"echo:ping"
    s.close()
    upstream.close()


def test_empty_allowlist_denies_everything():
    port = _start_proxy([])
    assert b"403" in _connect_via(port, "github.com:443")
