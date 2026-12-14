# SPDX-License-Identifier: MIT
"""Защита сети: лимит ответа соблюдается на деле, IPv4 внутри IPv6 не обходит запрет, чужой Host не включает демо."""
import ipaddress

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
