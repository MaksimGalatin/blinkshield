# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Карточка безопасности CoinGecko onchain по токенам транзакции — офлайн, подставной ответ."""
import blinkshield.link_guard as LG
from blinkshield.inspector import _coingecko_token_card


def _rep():
    return {"verdict": "ALLOW", "traffic_light": "GREEN", "risk_score": 5, "reasons": []}


def test_honeypot_blocks_and_developer_share_warns(monkeypatch):
    def fake(url, timeout_s=8.0, **kw):
        a = {"symbol": "BAD", "is_honeypot": "yes", "developer_holding_percentage": "35.5", "gt_score": "12.0",
             "holders": {"count": 40, "distribution_percentage": {"top_10": "97.1"}}}
        return 200, {"data": {"attributes": a}}
    monkeypatch.setattr(LG, "safe_fetch_json", fake)
    r = _rep(); _coingecko_token_card(r, ["MINT"])
    cats = {x["category"] for x in r["reasons"]}
    assert r["verdict"] == "BLOCK" and {"coingecko_honeypot", "developer_holds_a_lot", "few_holders_own_it"} <= cats
    assert r["coingecko_token_cards"][0]["top10_pct"] == 97.1


def test_clean_card_adds_nothing_and_errors_are_silent(monkeypatch):
    monkeypatch.setattr(LG, "safe_fetch_json", lambda url, timeout_s=8.0, **kw: (200, {"data": {"attributes": {"symbol": "OK", "is_honeypot": "no",
        "developer_holding_percentage": "0", "holders": {"distribution_percentage": {"top_10": "30"}}}}}))
    r = _rep(); _coingecko_token_card(r, ["MINT"])
    assert r["verdict"] == "ALLOW" and r["reasons"] == []
    monkeypatch.setattr(LG, "safe_fetch_json", lambda *a, **k: (_ for _ in ()).throw(OSError("net")))
    r = _rep(); _coingecko_token_card(r, ["MINT"])
    assert r["verdict"] == "ALLOW" and "coingecko_token_cards" not in r
