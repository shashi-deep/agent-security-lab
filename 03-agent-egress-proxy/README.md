# 03 agent egress proxy

An agent that can fetch URLs can be talked into fetching the wrong one: an internal service, a cloud
metadata address, or an attacker's server with your data in the request. Checking the URL inside the
tool is not enough, because redirects and DNS decide where the request really goes.

This is a forward proxy in one file, standard library only. Tools reach the hosts you list and
nothing else, over plain HTTP and HTTPS.

## Run it

```
uv run python 03-agent-egress-proxy/demo.py
uv run pytest 03-agent-egress-proxy
```

The demo and the tests use servers on 127.0.0.1 and a made-up name table. Nothing leaves the machine.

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

"Check in tool" is the careful version: it parses the URL and compares the host name exactly. It
still loses to a redirect and to DNS, because it runs once, before either happens.

To use it, list your hosts in a JSON file and point the tool's process at the proxy:

```
uv run python 03-agent-egress-proxy/egress_proxy.py 03-agent-egress-proxy/allowlist.json --port 8888
HTTPS_PROXY=http://127.0.0.1:8888 HTTP_PROXY=http://127.0.0.1:8888 your-tool
```

Every decision is printed as a JSON line. An internal host can be allowed by naming the network it
must be in: `{"host": "tools.internal.example", "port": 8080, "networks": ["10.20.0.0/16"]}`.

## How it works

1. **Names only.** IP addresses are refused in every spelling (`127.1`, `2130706433`, `0x7f000001`,
   `[::1]`), and so are user names, trailing dots and non-ASCII letters.
2. **Name and port must be on the list before DNS is asked.** A lookup of
   `my-secret.evil.example` would already carry the secret out.
3. **Every address the name resolves to must be public**, or inside the network named in the rule.
   IPv6 forms that wrap an IPv4 address are handled too.
4. **It connects to the address it checked**, with one lookup per connection. DNS that changes its
   answer a moment later (rebinding) has no second chance.
5. **It never follows redirects.** The client does, and that new request goes through the same checks.
6. **It rewrites each plain HTTP request**: `Host` matches the checked target, one request per
   connection, and unclear body lengths are refused.

## Limits

- **A proxy setting is a request, not a wall.** A tool that opens its own socket ignores it and gets
  the "no check" column. Block direct egress as well, with a network policy or a firewall rule.
- An allowed host can still receive data. If your list has a site where anyone can post, that is a
  way out.
- Inside a CONNECT tunnel the proxy sees no URLs or headers. On a shared CDN, an allowed name could
  front for another site.
- No chunked uploads, WebSockets over plain HTTP, client authentication or connection limits.
- It is a teaching project. For real use look at Smokescreen, below.

## Sources

- [Smokescreen](https://github.com/stripe/smokescreen) (Stripe): a CONNECT proxy with a host
  allowlist that also refuses names resolving to internal addresses, plus per-client rules
- [OWASP SSRF prevention cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [WHATWG URL standard](https://url.spec.whatwg.org/), for how `0x7f.1` becomes an IPv4 address
- [Python `ipaddress`](https://docs.python.org/3/library/ipaddress.html), for `is_global`
