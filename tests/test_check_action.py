# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""BlinkShield как Blink: GET отдаёт карточку с полем ссылки, POST — external-link на проверку, без транзакции."""
import json
from urllib.parse import quote

from blinkshield.server import _route_request


def test_get_card_and_post_external_link():
    s, ct, body = _route_request("GET", "/api/actions/check", b"", "blinkshield.vercel.app")
    meta = json.loads(body)
    assert s == 200 and meta["links"]["actions"][0]["parameters"][0]["name"] == "url"
    u = "https://dial.to/?action=solana-action:https://example.org/api/actions/x"
    s, ct, body = _route_request("POST", "/api/actions/check?url=" + quote(u, safe=""), b'{"account":"x"}', "blinkshield.vercel.app")
    r = json.loads(body)
    assert s == 200 and r["type"] == "external-link" and r["externalLink"].startswith("https://blinkshield.vercel.app/?check=")
    assert "transaction" not in r


def test_post_refuses_non_links():
    s, _, _ = _route_request("POST", "/api/actions/check?url=javascript:alert(1)", b"{}", "blinkshield.vercel.app")
    assert s == 400
