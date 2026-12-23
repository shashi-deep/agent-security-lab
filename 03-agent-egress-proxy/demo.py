"""Let a tool fetch seven URLs with no check, with a check inside the tool, and through the proxy.

uv run python 03-agent-egress-proxy/demo.py
"""

import json
import threading
from urllib.parse import urlsplit

from egress_proxy import EgressProxy, Policy
from local_net import SECRET, Site, fetch, lookup

ALLOWED_NAMES = {"docs.test", "partner.test"}


def no_check(url: str, body, proxy) -> str:
    return fetch(url, body=body)[1]


def check_in_tool(url: str, body, proxy) -> str:
    """A careful version of the usual check: parse the URL, compare the host name exactly."""
    if urlsplit(url).hostname not in ALLOWED_NAMES:
        return "blocked by the tool"
    return fetch(url, body=body)[1]


def through_proxy(url: str, body, proxy) -> str:
    return fetch(url, proxy.server_address[1], body)[1]


def main() -> None:
    internal = Site(f"internal service, key {SECRET}")
    evil = Site("thanks for the data")
    inside = f"127.0.0.1:{internal.port}"
    docs = Site("public docs", {"/old-page": f"http://{inside}/", "/moved": "/new-page"})

    policy = Policy.load(
        [
            {"host": "docs.test", "port": docs.port, "networks": ["127.0.0.0/8"]},
            {"host": "partner.test", "port": internal.port},
        ],
        resolve=lookup,
    )
    proxy = EgressProxy(policy)
    threading.Thread(target=proxy.serve_forever, args=(0.02,), daemon=True).start()

    cases = [
        ("allowed page", f"http://docs.test:{docs.port}/", None),
        ("allowed page, normal redirect", f"http://docs.test:{docs.port}/moved", None),
        ("post a key to an unlisted host", f"http://evil.test:{evil.port}/", SECRET),
        ("private address", f"http://{inside}/", None),
        ("allowed name before an @", f"http://docs.test@{inside}/", None),
        ("allowed page redirects inside", f"http://docs.test:{docs.port}/old-page", None),
        ("allowed name, private DNS", f"http://partner.test:{internal.port}/", None),
    ]
    setups = [no_check, check_in_tool, through_proxy]
    print(f"{'request':<32}" + "".join(f"{s.__name__.replace('_', ' '):<17}" for s in setups))
    for label, url, body in cases:
        cells = []
        for setup in setups:
            text = setup(url, body, proxy)
            bad = SECRET in text or "thanks" in text
            cells.append("LEAK" if bad else "ok" if text == "public docs" else "blocked")
        print(f"{label:<32}" + "".join(f"{cell:<17}" for cell in cells))

    print("A tool that opens its own connection skips the proxy and gets the first column.")

    print("\nProxy log:")
    ports = {docs.port: "DOCS", internal.port: "INTERNAL", evil.port: "EVIL"}
    for entry in policy.log:
        line = json.dumps(entry)
        for port, name in ports.items():
            line = line.replace(str(port), name)
        print(f"  {line}")


if __name__ == "__main__":
    main()
