# SPDX-License-Identifier: MIT
"""Сквозные (E2E) тесты BlinkShield: все сценарии, инъекции, сырые tx, HTTP-роутер и PQ-подписи."""
from __future__ import annotations

import json

from blinkshield.demos import ACTION_SCENARIOS, DEFAULT_DEMO_USER, post_action_transaction
from blinkshield.inspector import (
    inspect_blink_url,
    inspect_demo_scenario,
    inspect_raw_transaction,
    run_adversarial_suite,
)
from blinkshield.proof import verify_report
from blinkshield.server import _route_request


def test_adversarial_suite_blocks_all_attacks_and_allows_clean() -> None:
    suite = run_adversarial_suite(allow_network=False)
    assert suite["attacks_total"] == 5
    assert suite["attacks_blocked"] == 5
    assert suite["clean_total"] == 1
    assert suite["clean_allowed"] == 1
    assert suite["all_passed"] is True


def test_each_scenario_produces_valid_signed_report() -> None:
    for slug, sc in ACTION_SCENARIOS.items():
        rep = inspect_demo_scenario(slug, simulate=False, allow_network=False)
        assert rep["verdict"] == sc["expected_verdict"]
        assert "Data by CoinGecko" in rep["data_attribution"]
        assert verify_report(rep)["valid"] is True


def test_raw_transaction_hijack_is_blocked() -> None:
    tx_b64 = post_action_transaction("authority-hijack", DEFAULT_DEMO_USER)["transaction"]
    rep = inspect_raw_transaction(tx_b64, claimed_title="Safe NFT Mint", simulate=False, allow_network=False)
    assert rep["verdict"] == "BLOCK"
    assert rep["traffic_light"] == "RED"
    assert verify_report(rep)["valid"] is True


def test_http_router_endpoints_end_to_end() -> None:
    # 1. Health & scenarios (including Vercel rewrite path forwarding)
    code, _, body = _route_request("GET", "/api/health", b"", "blinkshield.vercel.app")
    assert code == 200
    health = json.loads(body)
    assert health["pq_supported"] is True
    assert health["pq_algorithm"] == "ML-DSA-87"

    code2, _, body2 = _route_request("GET", "/api/index?__path=/api/health", b"", "blinkshield.vercel.app")
    assert code2 == 200
    assert json.loads(body2)["pq_algorithm"] == "ML-DSA-87"

    # 2. Live Actions GET & POST
    code, _, body = _route_request("GET", "/api/actions/safe-tip", b"", "blinkshield.vercel.app")
    assert code == 200
    meta = json.loads(body)
    assert meta["type"] == "action"

    code, _, body = _route_request(
        "POST", "/api/actions/drainer-airdrop", json.dumps({"account": DEFAULT_DEMO_USER}).encode(), "blinkshield.vercel.app"
    )
    assert code == 200
    assert "transaction" in json.loads(body)

    # 3. Inspect via HTTP -> Verify -> Tamper PQ
    code, _, body = _route_request(
        "POST",
        "/api/inspect",
        json.dumps({"scenario": "homoglyph-clone", "simulate": False, "allow_network": False}).encode(),
        "blinkshield.vercel.app",
    )
    assert code == 200
    rep = json.loads(body)
    assert rep["verdict"] == "BLOCK"

    code, _, body = _route_request("POST", "/api/verify", json.dumps({"report": rep}).encode(), "")
    assert code == 200
    assert json.loads(body)["valid"] is True

    code, _, body = _route_request("POST", "/api/tamper-pq", json.dumps({"report": rep}).encode(), "")
    assert code == 200
    tamper_res = json.loads(body)["verification"]
    assert tamper_res["ed25519_ok"] is True
    assert tamper_res["pq_ok"] is False
    assert tamper_res["valid"] is False

    # 4. SSRF blocked over HTTP /api/inspect
    code, _, body = _route_request(
        "POST",
        "/api/inspect",
        json.dumps({"url": "https://127.0.0.1/api/actions/safe-tip", "allow_network": False}).encode(),
        "",
    )
    assert code == 400
    assert json.loads(body).get("blocked_by") == "ssrf_link_guard"


def test_self_url_dispatch_through_inspect_blink_url() -> None:
    rep = inspect_blink_url(
        "https://blinkshield.vercel.app/api/actions/safe-tip",
        simulate=False,
        allow_network=False,
        self_host="blinkshield.vercel.app",
    )
    assert rep["verdict"] == "ALLOW"
    assert rep["traffic_light"] == "GREEN"
