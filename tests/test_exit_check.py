# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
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


def test_lookalike_source_url_blocks_offline():
    r = rep(); r["source_url"] = "https://jup-ag.com/api/actions/swap"
    I._exit_check(r, {}, False)
    assert r["verdict"] == "BLOCK" and r["reasons"][0]["category"] == "lookalike_domain"


def test_permanent_delegate_from_rpc_blocks(monkeypatch):
    import io, json as j
    class R(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): return False
    payload = {"result": {"value": [{"data": {"parsed": {"info": {"extensions": [{"extension": "permanentDelegate", "state": {"delegate": "D1"}}]}}}}]}}
    monkeypatch.setattr("blinkshield.link_guard.safe_urlopen", lambda *a, **k: R(j.dumps(payload).encode()))
    r = rep(); I._token2022_check(r, ["Tok1"])
    assert r["verdict"] == "BLOCK" and r["reasons"][-1]["category"] == "token2022_permanent_delegate"


def test_known_project_domain_is_noted():
    r = rep(); r["source_url"] = "https://worker.jup.ag/blinks/swap/SOL-USDC"
    I._exit_check(r, {}, False)
    assert any(x["category"] == "known_project_domain" for x in r["reasons"]) and r["verdict"] == "ALLOW"


def test_lookalike_blink_is_blocked_without_contacting_it(monkeypatch):
    import blinkshield.link_guard as LG
    monkeypatch.setattr(LG, "safe_fetch_json", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not fetch")))
    r = I.inspect_blink_url("https://jup-ag.com/api/actions/swap", allow_network=True, simulate=False)
    assert r["verdict"] == "BLOCK" and r["reasons"][0]["category"] == "lookalike_domain" and r["receipt"]["sha256"]
