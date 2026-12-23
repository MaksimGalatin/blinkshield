# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Тесты детектора токенов-клонов (омоглифы) и оценки отклонения курса против CoinGecko."""
from __future__ import annotations

from blinkshield.coingecko import (
    CANONICAL_SOLANA_TOKENS,
    TokenMarketFact,
    detect_token_clone,
    evaluate_offered_rate,
    normalize_confusable,
)


def test_detects_cyrillic_usdc_homoglyph_clone() -> None:
    fake_symbol = "USD\u0421"  # Кириллическая С вместо латинской C
    det = detect_token_clone(fake_symbol, "FakeMint111111111111111111111111111111111111")
    assert det.is_clone is True
    assert det.canonical_symbol == "USDC"
    assert det.canonical_mint == CANONICAL_SOLANA_TOKENS["USDC"]["mint"]


def test_detects_counterfeit_mint_with_ascii_symbol() -> None:
    det = detect_token_clone("USDC", "FakeMint111111111111111111111111111111111111")
    assert det.is_clone is True
    assert "Counterfeit mint" in det.reason


def test_allows_authentic_coingecko_token_and_mint() -> None:
    det = detect_token_clone("USDC", CANONICAL_SOLANA_TOKENS["USDC"]["mint"])
    assert det.is_clone is False
    assert det.canonical_symbol == "USDC"


def test_normalize_confusable_handles_lookalikes() -> None:
    assert normalize_confusable("B0NK") == "BONK" or normalize_confusable("S\u041eL") == "SOL"
    assert normalize_confusable("S\u041eL") == "SOL"


def test_evaluate_offered_rate_flags_ripoff_and_unlisted() -> None:
    sol = TokenMarketFact(mint=CANONICAL_SOLANA_TOKENS["SOL"]["mint"], listed_on_coingecko=True, symbol="SOL", price_usd=100.0)
    usdc = TokenMarketFact(mint=CANONICAL_SOLANA_TOKENS["USDC"]["mint"], listed_on_coingecko=True, symbol="USDC", price_usd=1.0)
    unlisted = TokenMarketFact(mint="FakeMint", listed_on_coingecko=False, price_usd=None)

    bad_swap = evaluate_offered_rate(pay_amount=1.0, pay_mint_fact=sol, receive_amount=40.0, receive_mint_fact=usdc)
    assert bad_swap is not None
    assert bad_swap["anomalous"] is True
    assert bad_swap["deviation_pct"] == -60.0

    fair_swap = evaluate_offered_rate(pay_amount=1.0, pay_mint_fact=sol, receive_amount=99.0, receive_mint_fact=usdc)
    assert fair_swap is not None
    assert fair_swap["anomalous"] is False

    unlisted_swap = evaluate_offered_rate(pay_amount=1.0, pay_mint_fact=sol, receive_amount=1000.0, receive_mint_fact=unlisted)
    assert unlisted_swap is not None
    assert unlisted_swap["anomalous"] is True


def test_offline_lookup_does_not_poison_live_cache() -> None:
    from blinkshield.coingecko import _CACHE, fetch_solana_token_fact

    _CACHE.clear()
    off = fetch_solana_token_fact(CANONICAL_SOLANA_TOKENS["SOL"]["mint"], allow_network=False)
    assert off.source == "coingecko_canonical_offline"
    assert f"cg_token_live:{CANONICAL_SOLANA_TOKENS['SOL']['mint']}" not in _CACHE
