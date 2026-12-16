"""Egress-filtering proxy for sandbox network mode "proxy".

Topology (orchestrated by start_proxy / consumed by `wolfgang sandbox run`):

  wolfgang container ──(internal, no external route)── proxy container ── internet

The wolfgang container joins ONLY an `--internal` podman network, so raw
non-HTTP egress and direct DNS-to-internet are dead regardless of proxy
cooperation. The proxy container joins both the internal network and the
default network and enforces the profile's ``egress_allow`` domain list.

This file doubles as the in-container proxy program (stdlib only — it runs
with the image's bare python, no deps):

    python3 sandbox/proxy.py --port 3128 --allow api.anthropic.com,github.com

Allowlist entries: exact hostname, or ``*.suffix`` (matches any subdomain and
the bare suffix). Every decision is logged to stdout → `podman logs`.
"""
from __future__ import annotations

import argparse
import select
import socket
import subprocess
import sys
import threading
import time

PROXY_PORT = 3128
BUFSIZE = 65536


# --- allowlist -----------------------------------------------------------------

def host_allowed(host: str, allowlist: list[str]) -> bool:
    host = (host or "").lower().rstrip(".")
    for entry in allowlist:
        entry = entry.lower().strip().rstrip(".")
        if not entry:
            continue
        if entry.startswith("*."):
            suffix = entry[2:]
            if host == suffix or host.endswith("." + suffix):
                return True
        elif host == entry:
            return True
    return False


# --- proxy server (stdlib, threaded) ---------------------------------------------

def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _pipe(a: socket.socket, b: socket.socket) -> None:
    sockets = [a, b]
    try:
        while True:
            readable, _, _ = select.select(sockets, [], [], 60)
            if not readable:
                return
            for src in readable:
                data = src.recv(BUFSIZE)
                if not data:
                    return
                (b if src is a else a).sendall(data)
    except OSError:
        pass


def _handle(client: socket.socket, addr, allowlist: list[str]) -> None:
    try:
        client.settimeout(30)
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = client.recv(BUFSIZE)
            if not chunk:
                return
            head += chunk
            if len(head) > 65536:
                return
        request, _, body = head.partition(b"\r\n\r\n")
        line = request.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        parts = line.split()
        if len(parts) < 3:
            return
        method, target = parts[0], parts[1]

        if method == "CONNECT":
            host, _, port = target.partition(":")
            port = int(port or 443)
            if not host_allowed(host, allowlist):
                _log(f"DENY  {addr[0]} CONNECT {host}:{port}")
                client.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\negress denied by sandbox profile\n")
                return
            _log(f"ALLOW {addr[0]} CONNECT {host}:{port}")
            upstream = socket.create_connection((host, port), timeout=30)
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            client.settimeout(None)
            _pipe(client, upstream)
            upstream.close()
            return

        # Plain-HTTP absolute-URI request (http://host/path).
        if target.lower().startswith("http://"):
            rest = target[7:]
            hostport, _, path = rest.partition("/")
            host, _, port = hostport.partition(":")
            port = int(port or 80)
            if not host_allowed(host, allowlist):
                _log(f"DENY  {addr[0]} {method} {host}")
                client.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\negress denied by sandbox profile\n")
                return
            _log(f"ALLOW {addr[0]} {method} {host}")
            upstream = socket.create_connection((host, port), timeout=30)
            first = f"{method} /{path} {parts[2]}\r\n".encode("latin-1")
            rest_headers = request.split(b"\r\n", 1)[1] if b"\r\n" in request else b""
            upstream.sendall(first + rest_headers + b"\r\n\r\n" + body)
            client.settimeout(None)
            _pipe(client, upstream)
            upstream.close()
            return

        client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
    except Exception as e:
        _log(f"ERROR {addr[0]}: {e}")
    finally:
        try:
            client.close()
        except OSError:
            pass


def serve(port: int, allowlist: list[str]) -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(64)
    _log(f"egress proxy listening on :{port}; allowlist: {', '.join(allowlist) or '(empty — all denied)'}")
    while True:
        client, addr = server.accept()
        threading.Thread(target=_handle, args=(client, addr, allowlist), daemon=True).start()


# --- host-side orchestration -------------------------------------------------------

def network_name(profile_name: str) -> str:
    return f"wolfgang-airgap-{profile_name}"


def proxy_container_name(profile_name: str) -> str:
    return f"wolfgang-proxy-{profile_name}"


def start_proxy(profile: dict, image: str) -> tuple[str, str, str]:
    """Create the internal network and start the filtering proxy container.
    Returns (network_name, proxy_container_name, proxy_ip_on_internal_net).
    Raises on failure."""
    impl = profile.get("network", {}).get("proxy_impl", "bundled")
    if impl == "malgra":
        raise RuntimeError(
            "proxy_impl = 'malgra' is not wired up yet — malgra-proxy runs host-side and is "
            "unreachable from the internal network. Use proxy_impl = 'bundled' (its ALLOW/DENY "
            "log gives the same egress audit trail).")

    name = profile["name"]
    net = network_name(name)
    proxy = proxy_container_name(name)
    allow = ",".join(str(d) for d in profile.get("network", {}).get("egress_allow", []))

    subprocess.run(["podman", "network", "rm", "-f", net], capture_output=True)
    # --internal: no external route — the airgap backstop. --disable-dns: the airgap
    # resolver can't forward external names, and a dual-homed container's resolv.conf would
    # otherwise point only at that dead resolver; disabling it lets the proxy inherit the
    # DEFAULT network's forwarding resolver. wolfgang consequently can't resolve the proxy by
    # name, so it addresses the proxy by IP (returned below, threaded into HTTP_PROXY).
    proc = subprocess.run(["podman", "network", "create", "--internal", "--disable-dns", net],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"podman network create failed: {proc.stderr.strip()}")

    subprocess.run(["podman", "rm", "-f", proxy], capture_output=True)
    # Joins BOTH the internal net (reachable by wolfgang) and the default net
    # (reaches the internet). Runs the stdlib proxy with the image's bare python.
    proc = subprocess.run([
        "podman", "run", "-d", "--rm", "--init", "--name", proxy,
        "--network", net, "--network", "podman",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--read-only", "--tmpfs", "/tmp",
        "--entrypoint", "python3",
        image,
        "/opt/wolfgang/wolfgang/sandbox/proxy.py", "--port", str(PROXY_PORT), "--allow", allow,
    ], capture_output=True, text=True)
    if proc.returncode != 0:
        subprocess.run(["podman", "network", "rm", "-f", net], capture_output=True)
        raise RuntimeError(f"proxy container failed to start: {proc.stderr.strip()}")

    # The proxy's IP on the internal network — wolfgang can't resolve it by name
    # (DNS is disabled there), so it connects to this IP.
    ip = subprocess.run(
        ["podman", "inspect", "-f",
         "{{(index .NetworkSettings.Networks \"" + net + "\").IPAddress}}", proxy],
        capture_output=True, text=True)
    proxy_ip = ip.stdout.strip()
    if not proxy_ip:
        stop_proxy(proxy, net)
        raise RuntimeError("could not determine proxy container IP on the internal network")
    return net, proxy, proxy_ip


def stop_proxy(container: str, network: str | None) -> None:
    subprocess.run(["podman", "rm", "-f", container], capture_output=True)
    if network:
        subprocess.run(["podman", "network", "rm", "-f", network], capture_output=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="wolfgang sandbox egress proxy")
    ap.add_argument("--port", type=int, default=PROXY_PORT)
    ap.add_argument("--allow", default="", help="comma-separated domain allowlist")
    ns = ap.parse_args()
    serve(ns.port, [d for d in ns.allow.split(",") if d.strip()])
