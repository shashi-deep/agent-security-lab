import datetime
import http.client
import ipaddress
import socket
import ssl
import threading
import time

import egress_proxy
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from egress_proxy import Blocked, EgressProxy, Policy, is_public, split_target
from local_net import SECRET, Site, fetch, lookup

LOCAL = ["127.0.0.0/8"]


@pytest.fixture
def net():
    internal = Site(f"key {SECRET}")
    docs = Site(
        "public docs",
        {"/old": f"http://127.0.0.1:{internal.port}/", "/evil": "http://evil.test:1/"},
    )
    entries = [
        {"host": "docs.test", "port": docs.port, "networks": LOCAL},
        {"host": "partner.test", "port": internal.port},
    ]
    proxy = EgressProxy(Policy.load(entries, resolve=lookup))
    threading.Thread(target=proxy.serve_forever, args=(0.02,), daemon=True).start()
    yield proxy, docs, internal
    proxy.shutdown()
    proxy.server_close()
    docs.close()
    internal.close()


def raw(proxy, data: bytes) -> bytes:
    with socket.create_connection(proxy.server_address, 10) as conn:
        conn.sendall(data)
        reply = b""
        while chunk := conn.recv(4096):
            reply += chunk
    return reply


def policy(answers, networks=()):
    calls = []

    def resolve(host, port):
        calls.append(host)
        return answers

    entry = {"host": "api.test", "port": 443, "networks": list(networks)}
    return Policy.load([entry], resolve=resolve), calls


def test_allowed_page_and_post_body(net):
    proxy, docs, _ = net
    port = proxy.server_address[1]
    assert fetch(f"http://docs.test:{docs.port}/a?b=c", port) == (200, "public docs")
    assert fetch(f"http://docs.test:{docs.port}/up", port, "x" * 200_000)[0] == 200
    assert docs.requests[0][1] == "/a?b=c"
    assert len(docs.requests[1][3]) == 200_000


def test_redirect_target_is_checked_like_any_request(net):
    proxy, docs, internal = net
    for path in ("/old", "/evil"):
        status, text = fetch(f"http://docs.test:{docs.port}{path}", proxy.server_address[1])
        assert status == 403 and "egress blocked" in text
    assert internal.requests == []


def test_allowed_name_with_private_dns_is_blocked(net):
    proxy, _, internal = net
    status, _ = fetch(f"http://partner.test:{internal.port}/", proxy.server_address[1])
    assert status == 403 and internal.requests == []


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1",
        "127.1",
        "2130706433",
        "0x7f000001",
        "0x7f.0.0.1",
        "0177.0.0.1",
        "[::1]",
        "[::ffff:127.0.0.1]",
        "api.test@127.0.0.1",
        "api.test:443@127.0.0.1",
        "api.test.",
        "api.test%2eevil.test",
        "api.test\\@evil.test",
        "xapi.test",
        "api.test.evil.test",
        "\u0430pi.test",
        "localhost",
        "",
    ],
)
def test_host_tricks_are_blocked_without_a_dns_lookup(host):
    checker, lookups = policy(["93.184.215.14"])
    with pytest.raises(Blocked):
        checker.check(f"{host}:443")
    assert lookups == []
    assert checker.log[0]["verdict"] == "blocked"


@pytest.mark.parametrize(
    ("target", "reason"),
    [("127.1:80", "IP address"), ("[::1]:80", "IP address"), ("a.test@b.test:80", "user name")],
)
def test_the_reason_names_the_trick(target, reason):
    with pytest.raises(Blocked, match=reason):
        split_target(target)
    with pytest.raises(Blocked, match=reason):  # such a host cannot be put on the list either
        Policy.load([{"host": target.rpartition(":")[0], "port": 80}])


def test_port_is_part_of_the_rule():
    checker, _ = policy(["93.184.215.14"])
    assert checker.check("API.test:443") == ("93.184.215.14", 443)
    for port in ("22", "", "443x", "-443"):
        with pytest.raises(Blocked):
            checker.check(f"api.test:{port}")


@pytest.mark.parametrize(
    "answers",
    [[], ["10.0.0.5"], ["169.254.169.254"], ["93.184.215.14", "127.0.0.1"], ["::ffff:10.0.0.5"]],
)
def test_any_unexpected_address_blocks_the_name(answers):
    with pytest.raises(Blocked):
        policy(answers)[0].check("api.test:443")


def test_a_private_host_must_stay_in_its_own_network():
    assert policy(["10.20.1.1"], ["10.20.0.0/16"])[0].check("api.test:443")[0] == "10.20.1.1"
    for elsewhere in ("10.21.1.1", "127.0.0.1", "93.184.215.14"):
        with pytest.raises(Blocked):
            policy([elsewhere], ["10.20.0.0/16"])[0].check("api.test:443")


@pytest.mark.parametrize(
    "address",
    ["0.0.0.0", "100.64.0.1", "224.0.0.1", "::1", "fe80::1", "fd00::1", "2002:7f00:1::", "::",
     "64:ff9b::7f00:1", "64:ff9b::5db8:d70e", "::ffff:192.168.0.1", "::ffff:93.184.215.14",
     "::127.0.0.1", "::10.0.0.5", "fec0::1", "::ffff:0:7f00:1"],
)  # fmt: skip
def test_special_addresses_are_not_public(address):
    assert not is_public(ipaddress.ip_address(address))


@pytest.mark.parametrize("address", ["93.184.215.14", "2606:4700::6810:84e5"])
def test_ordinary_addresses_are_public(address):
    assert is_public(ipaddress.ip_address(address))


def test_connects_to_the_address_it_checked(net):
    """DNS that changes its answer between check and connect gets only one question."""
    _, docs, internal = net
    answers = iter([["127.0.0.1"], ["10.0.0.5"]])
    calls = []

    def resolve(host, port):
        calls.append(host)
        return next(answers)

    entry = {"host": "docs.test", "port": docs.port, "networks": LOCAL}
    with EgressProxy(Policy.load([entry], resolve=resolve)) as proxy:
        threading.Thread(target=proxy.serve_forever, args=(0.02,), daemon=True).start()
        assert fetch(f"http://docs.test:{docs.port}/", proxy.server_address[1])[0] == 200
        proxy.shutdown()
    assert calls == ["docs.test"]


def test_host_header_is_rewritten_and_only_one_request_passes(net):
    proxy, docs, _ = net
    target = f"docs.test:{docs.port}".encode()
    reply = raw(
        proxy,
        b"GET http://" + target + b"/one HTTP/1.1\r\nHost: partner.test\r\nX-Keep: 1\r\n"
        b"Proxy-Authorization: Basic abc\r\nConnection: keep-alive\r\n\r\n"
        b"GET /two HTTP/1.1\r\nHost: partner.test\r\n\r\n",
    )
    assert reply.startswith(b"HTTP/1.0 200")
    assert [request[1] for request in docs.requests] == ["/one"]
    headers = docs.requests[0][2]
    assert headers.get_all("Host") == [target.decode()] and headers["X-Keep"] == "1"
    assert "Proxy-Authorization" not in headers


def test_nothing_after_the_declared_body_is_passed_on():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        entry = {"host": "docs.test", "port": port, "networks": LOCAL}
        with EgressProxy(Policy.load([entry], resolve=lookup)) as proxy:
            threading.Thread(target=proxy.serve_forever, args=(0.02,), daemon=True).start()
            with socket.create_connection(proxy.server_address, 10) as client:
                line = f"POST http://docs.test:{port}/ HTTP/1.1\r\n".encode()
                client.sendall(line + b"Content-Length: 4\r\n\r\nbodyGET /second HTTP/1.1\r\n\r\n")
                upstream, _ = listener.accept()
                with upstream:
                    upstream.settimeout(0.5)
                    received = b""
                    try:
                        while chunk := upstream.recv(4096):
                            received += chunk
                    except TimeoutError:
                        pass
            proxy.shutdown()
    assert received.endswith(b"\r\n\r\nbody")


@pytest.mark.parametrize(
    "extra",
    [
        b"Transfer-Encoding: chunked\r\n",
        b"Content-Length: 5\r\nContent-Length: 6\r\n",
        b"Content-Length: +5\r\n",
        b"X-A: 1\nX-B: 2\r\n",
        b"X-A: 1\r\n folded\r\n",
        b"X-Big: " + b"a" * 40_000 + b"\r\n",
    ],
)
def test_ambiguous_requests_are_refused(net, extra):
    proxy, docs, _ = net
    line = f"POST http://docs.test:{docs.port}/ HTTP/1.1\r\n".encode()
    assert b" 400 " in raw(proxy, line + extra + b"\r\n")[:20]
    assert docs.requests == []


@pytest.mark.parametrize(
    "line", ["GET / HTTP/1.1", "GET https://docs.test/ HTTP/1.1", "GET ftp://docs.test/ HTTP/1.1"]
)
def test_only_absolute_http_urls_and_connect(net, line):
    assert b" 400 " in raw(net[0], f"{line}\r\n\r\n".encode())[:20]


def test_a_long_download_is_not_cut_and_a_quiet_tunnel_is_closed(monkeypatch):
    monkeypatch.setattr(egress_proxy, "TIMEOUT", 1)
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        entry = {"host": "docs.test", "port": port, "networks": LOCAL}
        with EgressProxy(Policy.load([entry], resolve=lookup)) as proxy:
            threading.Thread(target=proxy.serve_forever, args=(0.02,), daemon=True).start()
            with socket.create_connection(proxy.server_address, 10) as client:
                client.sendall(f"CONNECT docs.test:{port} HTTP/1.1\r\n\r\n".encode())
                upstream, _ = listener.accept()
                with upstream:
                    upstream.settimeout(10)
                    for _ in range(15):  # longer than the timeout, while the client sends nothing
                        upstream.sendall(b"part")
                        time.sleep(0.1)
                    client.sendall(b"more")
                    assert upstream.recv(4) == b"more"
                    assert upstream.recv(4) == b""  # both sides quiet: the proxy ends it
            proxy.shutdown()


def test_no_error_page_is_written_into_an_open_tunnel(net, monkeypatch):
    def broken(client, upstream):
        raise ConnectionResetError

    monkeypatch.setattr(egress_proxy, "tunnel", broken)
    proxy, docs, _ = net
    reply = raw(proxy, f"CONNECT docs.test:{docs.port} HTTP/1.1\r\n\r\n".encode())
    assert reply == b"HTTP/1.1 200 Connection established\r\n\r\n"


def tls_context(folder) -> ssl.SSLContext:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "docs.test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("docs.test")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (folder / "cert.pem").write_bytes(cert.public_bytes(pem))
    (folder / "key.pem").write_bytes(
        key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "cert.pem", folder / "key.pem")
    return context


def test_https_works_through_connect_and_other_targets_do_not(tmp_path):
    site = Site("over tls")
    site.server.socket = tls_context(tmp_path).wrap_socket(site.server.socket, server_side=True)
    entry = {"host": "docs.test", "port": site.port, "networks": LOCAL}
    client = ssl.create_default_context(cafile=tmp_path / "cert.pem")
    with EgressProxy(Policy.load([entry], resolve=lookup)) as proxy:
        threading.Thread(target=proxy.serve_forever, args=(0.02,), daemon=True).start()
        conn = http.client.HTTPSConnection(*proxy.server_address, context=client, timeout=10)
        conn.set_tunnel("docs.test", site.port)
        conn.request("GET", "/")
        assert conn.getresponse().read() == b"over tls"
        conn.close()
        for target in ("evil.test:443", f"127.0.0.1:{site.port}", "docs.test:22"):
            assert b" 403 " in raw(proxy, f"CONNECT {target} HTTP/1.1\r\n\r\n".encode())[:20]
        proxy.shutdown()
    site.close()
