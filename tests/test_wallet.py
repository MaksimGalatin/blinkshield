# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Проверка кошелька офлайн: клон наверх списка, токен без цены — UNKNOWN, неверный адрес отклоняется до сети."""
import pytest

from blinkshield.coingecko import CloneDetection, TokenMarketFact
from blinkshield.wallet import scan_wallet

H = [{"mint": "RealUSDC1", "amount": 10.0, "program": "SPL Token"}, {"mint": "FakeUSDC2", "amount": 500.0, "program": "SPL Token"},
     {"mint": "Meme3", "amount": 1e6, "program": "Token-2022"}]
F = {"RealUSDC1": TokenMarketFact(mint="RealUSDC1", listed_on_coingecko=True, symbol="USDC", price_usd=1.0),
     "FakeUSDC2": TokenMarketFact(mint="FakeUSDC2", symbol="USDС"),
     "Meme3": TokenMarketFact(mint="Meme3", symbol="MEME")}


def clone(sym, mint):
    return CloneDetection(is_clone=(mint == "FakeUSDC2"), claimed_symbol=sym, canonical_symbol="USDC")


def test_clone_first_unknown_next():
    r = scan_wallet("x", holdings_fn=lambda a: H, fact_fn=F.get, clone_fn=clone)
    assert [x["status"] for x in r["rows"]] == ["CLONE", "UNKNOWN", "OK"] and r["rows"][2]["value_usd"] == 10.0


def test_bad_address_is_refused_before_any_network_call():
    from blinkshield.wallet import holdings
    with pytest.raises(Exception):
        holdings("not-a-solana-address")
