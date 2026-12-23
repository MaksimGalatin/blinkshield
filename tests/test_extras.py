# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""signMessage, чёрный список, курс против Jupiter, пакетная проверка и лимит частоты."""
import base64
import json
from datetime import datetime, timedelta, timezone

from blinkshield import server as S
from blinkshield.demos import ATTACKER_ADDR, DEFAULT_DEMO_USER
from blinkshield.extras import RateLimiter, blocklist_hits, inspect_sign_message, jupiter_compare
from blinkshield.inspector import inspect_demo_scenario


def _siws(domain, addr, minutes_ago=1, nonce=True):
    ts = (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"{domain} wants you to sign in with your Solana account:\n{addr}\n\nSign in.\n\n" + (f"Nonce: abc123\n" if nonce else "") + f"Issued At: {ts}"


def test_sign_in_on_matching_site_is_allowed():
    r = inspect_sign_message(_siws("dial.to", DEFAULT_DEMO_USER), expected_host="dial.to", wallet_address=DEFAULT_DEMO_USER)
    assert r["verdict"] == "ALLOW" and r["type"] == "message"


def test_sign_in_for_another_site_is_blocked():
    r = inspect_sign_message(_siws("jup.ag", DEFAULT_DEMO_USER), expected_host="evil-blinks.xyz", wallet_address=DEFAULT_DEMO_USER)
    assert r["verdict"] == "BLOCK" and any(x["category"] == "sign_in_domain_mismatch" for x in r["reasons"])


def test_old_or_nonceless_sign_in_is_caution():
    r = inspect_sign_message(_siws("dial.to", DEFAULT_DEMO_USER, minutes_ago=90, nonce=False), expected_host="dial.to")
    cats = {x["category"] for x in r["reasons"]}
    assert r["verdict"] == "CAUTION" and {"old_sign_in_message", "sign_in_without_nonce"} <= cats


def test_seed_phrase_and_hidden_transaction_are_blocked():
    assert inspect_sign_message("Verify your wallet: type your seed phrase below")["verdict"] == "BLOCK"
    tx = inspect_demo_scenario("drainer-airdrop", allow_network=False, simulate=False)["transaction_analysis"]
    from blinkshield.demos import post_action_transaction
    b64 = post_action_transaction("drainer-airdrop", DEFAULT_DEMO_USER)["transaction"]
    r = inspect_sign_message(b64)
    assert r["verdict"] == "BLOCK" and r["reasons"][0]["category"] == "message_is_a_transaction" and tx


def test_sign_in_data_object_from_actions_spec():
    r = inspect_sign_message({"domain": "jup.ag", "address": DEFAULT_DEMO_USER, "nonce": "n1",
                              "issuedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}, expected_host="phish.example")
    assert r["verdict"] == "BLOCK"


def test_blocklist_blocks_demo_drainer():
    assert blocklist_hits([ATTACKER_ADDR]) and not blocklist_hits([DEFAULT_DEMO_USER])
    r = inspect_demo_scenario("drainer-airdrop", allow_network=False, simulate=False)
    assert any(x["category"] == "known_bad_address" for x in r["reasons"]) and r["verdict"] == "BLOCK"


def test_jupiter_compare_offline():
    fake = lambda url, timeout_s=8.0: (200, {"outAmount": str(100 * 10 ** 6)})
    assert jupiter_compare(1.0, "M", 80.0, 6, fetch=fake)["diff_pct"] == -20.0
    assert jupiter_compare(1.0, "M", 150.0, 6, fetch=fake)["diff_pct"] == 50.0
    assert jupiter_compare(1.0, "M", 80.0, 6, fetch=lambda u, timeout_s=8.0: (500, {})) is None


def test_rate_limiter_window():
    rl = RateLimiter(per_minute=3)
    assert all(rl.allow("ip", now=0) for _ in range(3)) and not rl.allow("ip", now=1) and rl.allow("ip", now=61)
    assert not rl.allow("ip2", cost=4, now=0)


def test_server_rate_limit_and_routes():
    S.LIMITER.hits.clear()
    body = json.dumps({"message": "hello"}).encode()
    codes = [S._route_request("POST", "/api/sign-message", body, "x", "9.9.9.9")[0] for _ in range(S.LIMITER.per_minute + 1)]
    assert codes[:-1] == [200] * S.LIMITER.per_minute and codes[-1] == 429
    S.LIMITER.hits.clear()
    st, _, b = S._route_request("POST", "/api/inspect-batch", json.dumps({"urls": []}).encode(), "x", "")
    assert st == 400
    st, _, b = S._route_request("POST", "/api/inspect-batch", json.dumps({"urls": ["http://127.0.0.1/x", "javascript:alert(1)"]}).encode(), "x", "")
    rows = json.loads(b)["results"]
    assert st == 200 and len(rows) == 2 and all(r["verdict"] in ("BLOCK", "ERROR") for r in rows)
    rep = json.loads(S._route_request("POST", "/api/sign-message", body, "x", "")[2])
    assert rep["receipt"]["sha256"] and base64
