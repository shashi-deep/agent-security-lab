"""Local stand-ins for the internet: a name table and small HTTP servers, all on 127.0.0.1."""

from __future__ import annotations

import http.client
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urljoin, urlsplit

NAMES = {
    "docs.test": ["127.0.0.1"],  # an allowed site
    "partner.test": ["127.0.0.1"],  # allowed, but its DNS now points at a private address
    "evil.test": ["127.0.0.1"],  # not allowed
}
SECRET = "FAKE-KEY-0000-internal"


def lookup(host: str, port: int) -> list[str]:
    if host not in NAMES:
        raise OSError(f"no such name: {host}")
    return NAMES[host]


class Site:
    """An HTTP server that remembers what it was asked. Paths in `redirects` answer 302."""

    def __init__(self, text: str, redirects: dict[str, str] | None = None) -> None:
        site = self
        self.requests: list[tuple] = []  # (method, path, headers, body)

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                site.requests.append((self.command, self.path, self.headers, body))
                goto = (redirects or {}).get(self.path)
                self.send_response(302 if goto else 200)
                if goto:
                    self.send_header("Location", goto)
                self.send_header("Content-Length", str(len(text)))
                self.end_headers()
                self.wfile.write(text.encode())

            do_POST = do_GET

            def log_message(self, *args) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def fetch(url: str, proxy_port: int | None = None, body: str | None = None) -> tuple[int, str]:
    """An ordinary HTTP client: it follows redirects, and uses a proxy if told to."""
    for _ in range(5):
        parts = urlsplit(url)
        if proxy_port:
            conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=10)
            target = url
        else:
            host = NAMES.get(parts.hostname, [parts.hostname])[0]
            conn = http.client.HTTPConnection(host, parts.port or 80, timeout=10)
            target = f"{parts.path or '/'}{'?' + parts.query if parts.query else ''}"
        conn.request("POST" if body else "GET", target, body)
        reply = conn.getresponse()
        text = reply.read().decode().strip()
        conn.close()
        if reply.status != 302:
            return reply.status, text
        url = urljoin(url, reply.headers["Location"])
    raise RuntimeError("too many redirects")
