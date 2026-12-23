# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Защита сети: лимит ответа соблюдается на деле, IPv4 внутри IPv6 не обходит запрет, чужой Host не включает демо."""
import ipaddress
import socket

import httpx
import pytest

from blinkshield import link_guard as LG
from blinkshield.inspector import _own_hosts


def _client_with(handler):
    real = httpx.Client

    def make(*a, **k):
        k["transport"] = httpx.MockTransport(handler)
        return real(*a, **k)
    return make


def test_response_over_limit_is_cut_without_loading_it_whole(monkeypatch):
    monkeypatch.setattr(LG, "assert_safe_public_url", lambda u: u)
    big = b'{"x":"' + b"a" * (LG.MAX_RESPONSE_BYTES + 10) + b'"}'
    monkeypatch.setattr(LG.httpx, "Client", _client_with(lambda req: httpx.Response(200, content=big)))
    with pytest.raises(LG.UnsafeLinkError):
        LG.safe_fetch_json("https://example.org/api")


def test_small_json_still_works(monkeypatch):
    monkeypatch.setattr(LG, "assert_safe_public_url", lambda u: u)
    monkeypatch.setattr(LG.httpx, "Client", _client_with(lambda req: httpx.Response(200, json={"title": "ok"})))
    assert LG.safe_fetch_json("https://example.org/api") == (200, {"title": "ok"})


def test_ipv4_hidden_in_ipv6_is_refused():
    for a in ("::ffff:127.0.0.1", "2002:7f00:1::", "2002:a9fe:a9fe::", "2001:0:4136:e378:8000:63bf:f5ff:fffe"):
        ip = ipaddress.ip_address(a)
        assert LG._is_forbidden_ip(ip), a


def test_client_host_header_does_not_make_a_foreign_domain_ours():
    assert "evil.example" not in _own_hosts("evil.example")
    assert "blinkshield.vercel.app" in _own_hosts(None)
    assert "127.0.0.1" in _own_hosts("127.0.0.1")


def _dns_that_changes_its_mind(port, asked):
    def dns(host, *_a, **_k):
        asked.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1" if len(asked) == 1 else "127.0.0.1", port))]
    return dns


@pytest.mark.parametrize("fetch", ["safe_fetch_json", "safe_urlopen"])
def test_second_dns_answer_cannot_lead_inside(monkeypatch, fetch):
    """DNS rebinding: проверка видит открытый адрес, а к соединению имя уже указывает на этот компьютер."""
    door = socket.create_server(("127.0.0.1", 0)); door.settimeout(0.5)
    port = door.getsockname()[1]
    monkeypatch.setattr(LG.socket, "getaddrinfo", _dns_that_changes_its_mind(port, []))
    with pytest.raises(LG.UnsafeLinkError, match="internal address"):
        getattr(LG, fetch)(f"https://rebind.example:{port}/api")
    with pytest.raises(TimeoutError):      # до внутренней двери соединение не дошло
        door.accept()
    door.close()


def test_httpx_request_goes_to_the_checked_address_under_the_site_name(monkeypatch):
    seen = []

    class Inner(httpx.BaseTransport):
        def handle_request(self, request):
            seen.append((request.url.host, request.headers["host"], request.extensions["sni_hostname"]))
            if len(seen) == 1:
                raise httpx.ConnectError("first address is down")
            return httpx.Response(200, json={"title": "ok"})
    monkeypatch.setattr(LG.socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ("1.1.1.1", "1.0.0.1")])
    with httpx.Client(transport=LG.PinnedTransport(Inner())) as c:
        assert c.get("https://site.example/x").json() == {"title": "ok"}
    assert seen == [("1.1.1.1", "site.example", "site.example"), ("1.0.0.1", "site.example", "site.example")]
