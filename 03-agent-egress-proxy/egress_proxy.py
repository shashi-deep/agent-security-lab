"""A forward proxy that lets an agent's tools reach only the hosts you list.

    python egress_proxy.py allowlist.json --port 8888

It handles plain HTTP and HTTPS (CONNECT). Each connection is checked by name, then by the address
the name resolves to, and the proxy connects to exactly the address it checked.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import socketserver
import sys
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

MAX_HEAD = 32 * 1024
TIMEOUT = 30
LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
HOST = re.compile(rf"{LABEL}(?:\.{LABEL})*", re.ASCII)
# A last label that is a number is an IPv4 address to most parsers: 127.1, 0x7f.1, 2130706433.
NUMERIC = re.compile(r"[0-9]+|0x[0-9a-f]*", re.ASCII)
HEADER = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+:[^\r\n\0]*")
PER_HOP = {b"connection", b"keep-alive", b"te", b"trailer", b"upgrade", b"host", b"expect"}
# Public IPv6 addresses all come from this block. Outside it are the IPv4-mapped, IPv4-compatible,
# NAT64 and old site-local ranges, some of which Python's is_global accepts.
PUBLIC_V6 = ipaddress.ip_network("2000::/3")
# Ranges inside that block that carry an IPv4 address: 6to4 and Teredo.
WRAPPERS = [ipaddress.ip_network(n) for n in ("2002::/16", "2001::/32")]


class Blocked(Exception):
    pass


def split_target(authority: str) -> tuple[str, int]:
    """Accept only 'name:port'. No user name, no IP address in any spelling, no trailing dot."""
    host, colon, port = authority.rpartition(":")
    if "@" in authority:
        raise Blocked("user name in the address")
    if not colon or not re.fullmatch(r"[0-9]{1,5}", port, re.ASCII):
        raise Blocked("no port")
    host = host.lower()
    if host.startswith("[") or NUMERIC.fullmatch(host.rpartition(".")[2]):
        raise Blocked("IP address instead of a name")
    if len(host) > 253 or not HOST.fullmatch(host):
        raise Blocked("not a plain host name")
    return host, int(port)


def is_public(address) -> bool:
    if address.version == 6 and address not in PUBLIC_V6:
        return False
    wrapped = any(address in network for network in WRAPPERS)
    return address.is_global and not address.is_multicast and not wrapped


def system_resolver(host: str, port: int) -> list[str]:
    found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [entry[4][0].partition("%")[0] for entry in found]


@dataclass
class Policy:
    """Allowed (host, port) pairs. A pair may name the private network it is expected to be in."""

    allow: dict[tuple[str, int], list]
    resolve: Callable[[str, int], list[str]] = system_resolver
    log: deque[dict] = field(default_factory=lambda: deque(maxlen=1000))  # the newest decisions
    report: Callable[[dict], None] = lambda entry: None

    @classmethod
    def load(cls, entries: list[dict], **options) -> Policy:
        allow = {}
        for entry in entries:
            target = split_target(f"{entry['host']}:{entry.get('port', 443)}")
            allow[target] = [ipaddress.ip_network(n) for n in entry.get("networks", [])]
        return cls(allow, **options)

    def check(self, authority: str) -> tuple[str, int]:
        """Return the exact address to connect to, or raise Blocked."""
        try:
            address = self.pick_address(*split_target(authority))
        except Blocked as reason:
            self.record("blocked", authority, str(reason))
            raise
        self.record("allowed", authority, address[0])
        return address

    def pick_address(self, host: str, port: int) -> tuple[str, int]:
        if (host, port) not in self.allow:
            raise Blocked("not on the allowlist")  # before DNS: a lookup can carry data out
        try:
            addresses = [ipaddress.ip_address(a) for a in self.resolve(host, port)]
        except (OSError, ValueError):
            raise Blocked("the name does not resolve") from None
        networks = self.allow[host, port]
        for address in addresses:
            expected = any(address in network for network in networks)
            if not (expected if networks else is_public(address)):
                raise Blocked("the name resolves to an address outside its expected network")
        if not addresses:
            raise Blocked("the name does not resolve")
        return str(addresses[0]), port

    def record(self, verdict: str, target: str, detail: str) -> None:
        entry = {"verdict": verdict, "target": target[:300], "detail": detail}
        self.log.append(entry)
        self.report(entry)


def read_head(client: socket.socket) -> tuple[list[bytes], bytes]:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = client.recv(4096)
        if not chunk or len(data) > MAX_HEAD:
            raise ValueError("incomplete or oversized request head")
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    if any(not HEADER.fullmatch(line) for line in lines[1:]):
        raise ValueError("malformed header")
    return lines, rest


def rebuild(method: str, path: str, authority: str, headers: list[bytes]) -> tuple[bytes, int]:
    """Write a fresh request head, so Host always matches the target that was checked."""
    kept, length = [], []
    for line in headers:
        name, _, value = line.partition(b":")
        name = name.lower()
        if name == b"transfer-encoding":
            raise ValueError("chunked uploads are not supported")
        if name == b"content-length":
            length.append(value.strip())
        elif name not in PER_HOP and not name.startswith(b"proxy-"):
            kept.append(line)
    if len(length) > 1 or any(not re.fullmatch(rb"[0-9]{1,15}", value) for value in length):
        raise ValueError("bad content-length")
    size = int(length[0]) if length else 0
    first = [f"{method} {path} HTTP/1.1".encode(), f"Host: {authority}".encode()]
    last = [b"Content-Length: %d" % size, b"Connection: close", b"", b""]
    return b"\r\n".join([*first, *kept, *last]), size


def copy(source: socket.socket, target: socket.socket, limit: float = float("inf")) -> None:
    """Copy until the source ends, either side fails, or `limit` bytes have passed."""
    try:
        while limit > 0 and (chunk := source.recv(int(min(65536, limit)))):
            target.sendall(chunk)
            limit -= len(chunk)
    except OSError:
        pass


def tunnel(client: socket.socket, upstream: socket.socket) -> None:
    """Pass bytes both ways until both sides finish or the whole tunnel is quiet for TIMEOUT."""
    last_active = time.monotonic()

    def one_way(source, target):
        nonlocal last_active
        try:
            while True:
                try:
                    chunk = source.recv(65536)
                except TimeoutError:
                    # A client that only receives a long download is silent, but not idle.
                    if time.monotonic() - last_active < TIMEOUT:
                        continue
                    break
                if not chunk:
                    break
                last_active = time.monotonic()
                target.sendall(chunk)
        except OSError:
            pass
        try:
            target.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    back = threading.Thread(target=one_way, args=(upstream, client), daemon=True)
    back.start()
    one_way(client, upstream)
    back.join()


class Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(TIMEOUT)
        try:
            lines, rest = read_head(self.request)
            match = re.fullmatch(r"([A-Z]+) ([!-~]+) HTTP/1\.[01]", lines[0].decode("latin-1"))
            if not match:
                raise ValueError("malformed request line")
            method, target = match.groups()
            if method == "CONNECT":
                self.connect(target, rest)
            else:
                self.forward(method, target, lines[1:], rest)
        except Blocked as reason:
            self.reply(403, f"egress blocked: {reason}")
        except ValueError as error:
            self.reply(400, str(error))
        except OSError:
            self.reply(502, "upstream connection failed")

    def connect(self, target: str, rest: bytes) -> None:
        with socket.create_connection(self.server.policy.check(target), TIMEOUT) as upstream:
            try:
                self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                upstream.sendall(rest)
                tunnel(self.request, upstream)
            except OSError:
                pass  # after the 200, an error page would be read as data from the site

    def forward(self, method: str, target: str, headers: list[bytes], rest: bytes) -> None:
        match = re.fullmatch(r"http://([^/?#\\]+)([/?][^#]*)?", target, re.IGNORECASE)
        if not match:
            raise ValueError("expected an absolute http:// URL")
        authority, path = match[1], match[2] or "/"
        if not re.search(r":[0-9]+$", authority):
            authority += ":80"
        address = self.server.policy.check(authority)
        head, size = rebuild(method, path if path[0] == "/" else f"/{path}", authority, headers)
        with socket.create_connection(address, TIMEOUT) as upstream:
            upstream.sendall(head + rest[:size])
            copy(self.request, upstream, size - len(rest[:size]))
            copy(upstream, self.request)

    def reply(self, status: int, text: str) -> None:
        body = f"{text}\n".encode()
        head = f"HTTP/1.1 {status} Egress proxy\r\nContent-Length: {len(body)}\r\n"
        try:
            self.request.sendall(f"{head}Connection: close\r\n\r\n".encode() + body)
        except OSError:
            pass


class EgressProxy(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, policy: Policy, port: int = 0) -> None:
        super().__init__(("127.0.0.1", port), Handler)
        self.policy = policy


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("allowlist", type=Path)
    parser.add_argument("--port", type=int, default=8888)
    args = parser.parse_args()

    def report(entry: dict) -> None:
        print(json.dumps(entry), file=sys.stderr, flush=True)

    policy = Policy.load(json.loads(args.allowlist.read_text("utf-8")), report=report)
    with EgressProxy(policy, args.port) as proxy:
        print(f"listening on 127.0.0.1:{args.port}", file=sys.stderr)
        proxy.serve_forever()


if __name__ == "__main__":
    main()
