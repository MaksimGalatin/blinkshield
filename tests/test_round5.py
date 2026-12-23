# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Пятый круг: разрешения кошелька, возраст домена, имена программ."""
from datetime import datetime, timedelta, timezone

from blinkshield.extras import domain_age_days, program_labels
from blinkshield.wallet import scan_wallet


class F:
    symbol, name, price_usd, listed_on_coingecko = "USDC", "USD Coin", 1.0, True


def test_wallet_approvals_listed_with_revoke_hint():
    hs = [{"mint": "M1", "amount": 5.0, "program": "SPL Token", "account": "ACC1", "delegate": "THIEF", "delegated_amount": 1e9},
          {"mint": "M2", "amount": 1.0, "program": "SPL Token", "account": "ACC2", "delegate": None, "delegated_amount": 0}]
    r = scan_wallet("x", holdings_fn=lambda a: hs, fact_fn=lambda m: F(), clone_fn=lambda s, m: None)
    assert len(r["approvals"]) == 1 and r["approvals"][0]["delegate"] == "THIEF" and "spl-token revoke ACC1" in r["approvals"][0]["how_to_revoke"]


def test_domain_age_from_rdap():
    d = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert domain_age_days("new-phish-test.xyz", fetch=lambda dom: {"events": [{"eventAction": "registration", "eventDate": d}]}) == 3
    assert domain_age_days("broken-test.xyz", fetch=lambda dom: (_ for _ in ()).throw(OSError())) is None


def test_program_labels_offline():
    from blinkshield.solana_tx import JUPITER_V6_PROGRAM, SYSTEM_PROGRAM
    lab = program_labels([SYSTEM_PROGRAM, JUPITER_V6_PROGRAM, "Unknown1111"], allow_network=False)
    assert lab[SYSTEM_PROGRAM] == "System Program" and lab[JUPITER_V6_PROGRAM].startswith("Jupiter") and lab["Unknown1111"] == "unknown program"


def test_bot_language_and_wallet():
    from blinkshield.telegram_bot import answer_for
    assert answer_for("/start", lang="es").startswith("Envíame") and answer_for("/start", lang="ru").startswith("Пришлите")
    fake = lambda url, **kw: {"verdict": "BLOCK", "traffic_light": "RED", "reasons": [{"severity": "critical", "message": "x"}],
                              "summary_metrics": {"sol_outflow": 1.5, "sol_outflow_usd": 84.0}}
    a = answer_for("https://x.example/api/actions/a", inspect=fake, lang="ru")
    assert a.startswith("🔴 ОПАСНО") and "Вы потеряли бы $84.00" in a
    scan = lambda addr: {"tokens_found": 2, "rows": [], "approvals": [{"delegate": "THIEF123", "amount": 5.0, "mint": "MINT12", "how_to_revoke": "spl-token revoke ACC"}]}
    w = answer_for("7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU", scan=scan)
    assert "can spend up to 5" in w and "spl-token revoke" in w
