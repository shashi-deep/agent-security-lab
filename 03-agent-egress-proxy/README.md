# 03 agent egress proxy

A forward proxy that lets an agent's tools reach only the hosts on an allowlist, over plain HTTP and
HTTPS. It is one Python file and needs only the standard library.

An agent that can fetch URLs can be led to fetch the wrong one: an internal service, a cloud metadata
address, or an attacker's server with your data in the request. A check inside the tool does not prevent
this, because redirects and DNS decide where the request goes after the check has run.

## Run it

```
uv run python 03-agent-egress-proxy/demo.py
uv run pytest 03-agent-egress-proxy
```

The demo and the tests use servers on 127.0.0.1 and an invented name table. Nothing leaves the machine.

```
request                         no check         check in tool    through proxy
allowed page                    ok               ok               ok
allowed page, normal redirect   ok               ok               ok
post a key to an unlisted host  LEAK             blocked          blocked
private address                 LEAK             blocked          blocked
allowed name before an @        LEAK             blocked          blocked
allowed page redirects inside   LEAK             LEAK             blocked
allowed name, private DNS       LEAK             LEAK             blocked
```

"Check in tool" parses the URL and compares the host name exactly. It misses the redirect and the DNS
case because it runs once, before either happens.

To use the proxy, list your hosts in a JSON file and point the tool's process at it:

```
uv run python 03-agent-egress-proxy/egress_proxy.py 03-agent-egress-proxy/allowlist.json --port 8888
HTTPS_PROXY=http://127.0.0.1:8888 HTTP_PROXY=http://127.0.0.1:8888 your-tool
```

Every decision is printed as a JSON line. An internal host can be allowed by naming the network it
must be in: `{"host": "tools.internal.example", "port": 8080, "networks": ["10.20.0.0/16"]}`.

## How it works

1. Only names are accepted. IP addresses are refused in every spelling (`127.1`, `2130706433`,
   `0x7f000001`, `[::1]`), and so are user names, trailing dots and non-ASCII letters.
2. Name and port must be on the list before DNS is asked. A lookup of `my-secret.evil.example` would
   already carry the secret out.
3. Every address the name resolves to must be public, or inside the network named in the rule. IPv6 forms
   that wrap an IPv4 address are refused.
4. The proxy connects to the address it checked, with one lookup per connection. A DNS answer that
   changes a moment later (rebinding) has no effect.
5. It never follows redirects. The client does, and that new request goes through the same checks.
6. Each plain HTTP request is rewritten: `Host` matches the checked target, one request is sent per
   connection, and unclear body lengths are refused.

## Limits

- A tool that opens its own socket ignores the proxy setting and gets the "no check" column. Block direct
  egress as well, with a network policy or a firewall rule.
- An allowed host can still receive data. A site on the list where anyone can post is a way out.
- Inside a CONNECT tunnel the proxy sees no URLs or headers. On a shared CDN, an allowed name could
  front for another site.
- Connections that are silent for 30 seconds are closed.
- Chunked uploads, WebSockets over plain HTTP, client authentication and connection limits are not
  supported.
- It is a reference implementation. Smokescreen, linked below, is a maintained proxy for production use.

## Sources

- [Smokescreen](https://github.com/stripe/smokescreen) (Stripe): a CONNECT proxy with a host
  allowlist that also refuses names resolving to internal addresses, plus per-client rules
- [OWASP SSRF prevention cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [WHATWG URL standard](https://url.spec.whatwg.org/), for how `0x7f.1` becomes an IPv4 address
- [Python `ipaddress`](https://docs.python.org/3/library/ipaddress.html), for `is_global`
