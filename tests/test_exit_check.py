# SPDX-License-Identifier: MIT
"""Проверка выхода: нет маршрута продажи — ALLOW становится CAUTION; продажа за треть цены — BLOCK; без сети — пропуск."""
from blinkshield import inspector as I


def rep(verdict="ALLOW"):
    return {"verdict": verdict, "traffic_light": "GREEN", "risk_score": 5, "reasons": [],
            "summary_metrics": {"sol_price_usd": 60.0},
            "transaction_analysis": {"token_mints": ["Tok1"], "instructions": [{"details": {"mint": "Tok1", "decimals": 6}}]}}


def test_no_route_turns_allow_into_caution(monkeypatch):
    monkeypatch.setattr("blinkshield.link_guard.safe_fetch_json", lambda *a, **k: (400, {}))
    r = rep(); I._exit_check(r, {"Tok1": {"price_usd": 0.5}}, True)
    assert r["verdict"] == "CAUTION" and r["reasons"][-1]["category"] == "cannot_sell_back"


def test_selling_for_a_third_is_blocked(monkeypatch):
    monkeypatch.setattr("blinkshield.link_guard.safe_fetch_json", lambda *a, **k: (200, {"outAmount": str(int(0.1 * 1e9))}))
    r = rep(); I._exit_check(r, {"Tok1": {"price_usd": 0.5}}, True)        # $20 → 0.1 SOL = $6
    assert r["verdict"] == "BLOCK" and r["exit_check"][0]["loss_pct"] == 70.0


def test_offline_is_skipped():
    r = rep(); I._exit_check(r, {}, False)
    assert "exit_check" not in r and r["verdict"] == "ALLOW"


def test_brand_new_token_is_a_caution(monkeypatch):
    import datetime as dt
    monkeypatch.setattr("blinkshield.link_guard.safe_fetch_json", lambda *a, **k: (200, {"outAmount": str(int(0.33 * 1e9))}))
    fresh = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r = rep(); I._exit_check(r, {"Tok1": {"price_usd": 0.5, "first_pool_created": fresh}}, True)
    assert r["verdict"] == "CAUTION" and any(x["category"] == "brand_new_token" for x in r["reasons"])
