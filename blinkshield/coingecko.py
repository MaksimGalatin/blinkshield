# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Клиент CoinGecko API и GeckoTerminal Onchain для проверки цен, ликвидности, листинга и клонов токенов Solana."""
from __future__ import annotations

import os
import time
import unicodedata
from dataclasses import asdict, dataclass, field
from typing import Any

import httpx

DATA_ATTRIBUTION = "Data by CoinGecko (CoinGecko API & GeckoTerminal)"

COINGECKO_BASE = "https://api.coingecko.com/api/v3"
COINGECKO_PRO_BASE = "https://pro-api.coingecko.com/api/v3"
GECKOTERMINAL_BASE = "https://api.geckoterminal.com/api/v2"

# Эталонные адреса ключевых токенов Solana для защиты от подделок и омоглифов (по данным CoinGecko)
CANONICAL_SOLANA_TOKENS: dict[str, dict[str, Any]] = {
    "SOL": {
        "coin_id": "solana",
        "symbol": "SOL",
        "name": "Solana",
        "mint": "So11111111111111111111111111111111111111112",
        "decimals": 9,
    },
    "USDC": {
        "coin_id": "usd-coin",
        "symbol": "USDC",
        "name": "USD Coin",
        "mint": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "decimals": 6,
    },
    "USDT": {
        "coin_id": "tether",
        "symbol": "USDT",
        "name": "Tether",
        "mint": "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
        "decimals": 6,
    },
    "JUP": {
        "coin_id": "jupiter-exchange-solana",
        "symbol": "JUP",
        "name": "Jupiter",
        "mint": "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN",
        "decimals": 6,
    },
    "BONK": {
        "coin_id": "bonk",
        "symbol": "BONK",
        "name": "Bonk",
        "mint": "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263",
        "decimals": 5,
    },
    "WIF": {
        "coin_id": "dogwifcoin",
        "symbol": "WIF",
        "name": "dogwifhat",
        "mint": "EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm",
        "decimals": 6,
    },
    "RAY": {
        "coin_id": "raydium",
        "symbol": "RAY",
        "name": "Raydium",
        "mint": "4k3Dyjzvzp8eMZWUXbBCjEvwSkkk59S5iCNLY3QrkX6R",
        "decimals": 6,
    },
    "PYTH": {
        "coin_id": "pyth-network",
        "symbol": "PYTH",
        "name": "Pyth Network",
        "mint": "HZ1JovNiVvGrGNiiYvEozEVgZ58xaU3RKwX8eACQBCt3",
        "decimals": 6,
    },
    "JTO": {
        "coin_id": "jito-governance-token",
        "symbol": "JTO",
        "name": "Jito",
        "mint": "jtojtomepa8beP8AuQc6eXt5FriJwfFMwQx2v2f9mCL",
        "decimals": 9,
    },
    "MSOL": {
        "coin_id": "msol",
        "symbol": "mSOL",
        "name": "Marinade Staked SOL",
        "mint": "mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So",
        "decimals": 9,
    },
    "INF": {
        "coin_id": "socean-staked-sol",
        "symbol": "INF",
        "name": "Sanctum Infinity",
        "mint": "5oVNBeEEQvYi1cX3ir8Dx5n1P7pdxydbGF2X4TxVusJm",
        "decimals": 9,
    },
}

# Карта визуально похожих символов (кириллица, греческий и цифры-заменители) в латинские для ловли омоглифов
CONFUSABLE_CHAR_MAP = str.maketrans(
    {
        "А": "A", "а": "a", "В": "B", "Е": "E", "е": "e", "К": "K", "к": "k",
        "М": "M", "Н": "H", "О": "O", "о": "o", "Р": "P", "р": "p", "С": "C",
        "с": "c", "Т": "T", "Х": "X", "х": "x", "І": "I", "і": "i", "Ј": "J",
        "0": "O", "1": "I", "$": "S",
        "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K",
        "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X",
    }
)

_CACHE: dict[str, tuple[float, Any]] = {}


def _cache_get(key: str) -> Any | None:
    item = _CACHE.get(key)
    if not item:
        return None
    expires_at, val = item
    if time.time() > expires_at:
        _CACHE.pop(key, None)
        return None
    return val


def _cache_set(key: str, val: Any, ttl_s: float = 120.0) -> Any:
    _CACHE[key] = (time.time() + ttl_s, val)
    return val


def normalize_confusable(text: str) -> str:
    """Сводит омоглифы (кириллицу/греческий/цифры-двойники) к каноническому ASCII верхнего регистра."""
    decomposed = unicodedata.normalize("NFKC", (text or "").strip())
    return decomposed.translate(CONFUSABLE_CHAR_MAP).upper()


def has_mixed_or_confusable_script(text: str) -> bool:
    """Проверяет наличие не-ASCII букв внутри вроде бы латинского тикера (например, USDС с русской С)."""
    if not text:
        return False
    has_non_ascii = any(ord(ch) > 127 and ch.isalpha() for ch in text)
    has_ascii_alpha = any("A" <= ch.upper() <= "Z" for ch in text)
    return has_non_ascii and has_ascii_alpha


@dataclass(slots=True)
class TokenMarketFact:
    """Рыночная справка по токену Solana на основе данных CoinGecko и GeckoTerminal."""

    mint: str
    listed_on_coingecko: bool = False
    coin_id: str | None = None
    symbol: str | None = None
    name: str | None = None
    price_usd: float | None = None
    market_cap_usd: float | None = None
    fdv_usd: float | None = None
    volume_24h_usd: float | None = None
    pool_reserve_usd: float | None = None
    top_pool_dex: str | None = None
    first_pool_created: str | None = None   # самый ранний пул на GeckoTerminal: возраст токена
    source: str = "coingecko"
    data_attribution: str = DATA_ATTRIBUTION
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class CloneDetection:
    """Результат проверки токена/тикера на подделку или омоглиф."""

    is_clone: bool
    claimed_symbol: str
    canonical_symbol: str | None = None
    canonical_mint: str | None = None
    actual_mint: str | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _cg_headers() -> tuple[str, dict[str, str]]:
    """Подбирает базовый URL и заголовки CoinGecko (поддерживает работу без ключа, с Demo и Pro)."""
    api_key = (os.environ.get("COINGECKO_API_KEY") or "").strip()
    headers = {"User-Agent": "BlinkShield/0.1", "Accept": "application/json"}
    if not api_key:
        return COINGECKO_BASE, headers
    if api_key.startswith("CG-") and os.environ.get("COINGECKO_TIER", "").lower() == "pro":
        headers["x-cg-pro-api-key"] = api_key
        return COINGECKO_PRO_BASE, headers
    headers["x-cg-demo-api-key"] = api_key
    return COINGECKO_BASE, headers


def fetch_solana_token_fact(mint: str, *, allow_network: bool = True, timeout_s: float = 8.0) -> TokenMarketFact:
    """Получает цену, капитализацию, листинг и ликвидность токена Solana из CoinGecko и GeckoTerminal."""
    mint_clean = (mint or "").strip()

    # Если это базовый SOL (native / wSOL), CoinGecko удобнее отдаёт через /coins/solana
    is_native_sol = mint_clean in (
        "SOL",
        "11111111111111111111111111111111",
        "So11111111111111111111111111111111111111112",
    )

    fact = TokenMarketFact(mint=mint_clean)
    if not allow_network:
        # Офлайн-справка для юнит-тестов без сети — не пишем её в сетевой кэш, чтобы не портить живые цены!
        for info in CANONICAL_SOLANA_TOKENS.values():
            if info["mint"] == mint_clean or (is_native_sol and info["symbol"] == "SOL"):
                fact.listed_on_coingecko = True
                fact.coin_id = info["coin_id"]
                fact.symbol = info["symbol"]
                fact.name = info["name"]
                fact.source = "coingecko_canonical_offline"
                break
        return fact

    cached = _cache_get(f"cg_token_live:{mint_clean}")
    if cached is not None:
        return cached

    base_url, headers = _cg_headers()
    try:
        with httpx.Client(timeout=timeout_s, headers=headers) as client:
            if is_native_sol:
                r = client.get(
                    f"{base_url}/coins/solana",
                    params={
                        "localization": "false",
                        "tickers": "false",
                        "market_data": "true",
                        "community_data": "false",
                        "developer_data": "false",
                    },
                )
            else:
                r = client.get(
                    f"{base_url}/coins/solana/contract/{mint_clean}",
                    params={
                        "localization": "false",
                        "tickers": "false",
                        "market_data": "true",
                        "community_data": "false",
                        "developer_data": "false",
                    },
                )
            if r.status_code == 200:
                payload = r.json()
                md = payload.get("market_data") or {}
                fact.listed_on_coingecko = True
                fact.coin_id = payload.get("id")
                fact.symbol = str(payload.get("symbol") or "").upper() or None
                fact.name = payload.get("name")
                fact.price_usd = _safe_float((md.get("current_price") or {}).get("usd"))
                fact.market_cap_usd = _safe_float((md.get("market_cap") or {}).get("usd"))
                fact.fdv_usd = _safe_float((md.get("fully_diluted_valuation") or {}).get("usd"))
                fact.volume_24h_usd = _safe_float((md.get("total_volume") or {}).get("usd"))
                fact.source = "coingecko_api"
            elif r.status_code == 404:
                fact.listed_on_coingecko = False
                fact.source = "coingecko_not_listed"
            else:
                fact.error = f"CoinGecko HTTP {r.status_code}"
                # Фоллбэк на лёгкий /simple/price или /simple/token_price/solana при 429 на подробной ручке
                if is_native_sol:
                    sp = client.get(f"{base_url}/simple/price", params={"ids": "solana", "vs_currencies": "usd", "include_market_cap": "true", "include_24hr_vol": "true"})
                    if sp.status_code == 200 and "solana" in sp.json():
                        sd = sp.json()["solana"]
                        fact.listed_on_coingecko = True
                        fact.coin_id = "solana"
                        fact.symbol = "SOL"
                        fact.name = "Solana"
                        fact.price_usd = _safe_float(sd.get("usd"))
                        fact.market_cap_usd = _safe_float(sd.get("usd_market_cap"))
                        fact.volume_24h_usd = _safe_float(sd.get("usd_24h_vol"))
                        fact.source = "coingecko_simple_price"
                        fact.error = None
                else:
                    stp = client.get(f"{base_url}/simple/token_price/solana", params={"contract_addresses": mint_clean, "vs_currencies": "usd", "include_market_cap": "true", "include_24hr_vol": "true"})
                    if stp.status_code == 200 and mint_clean.lower() in {k.lower(): k for k in stp.json()}:
                        orig_k = {k.lower(): k for k in stp.json()}[mint_clean.lower()]
                        sd = stp.json()[orig_k]
                        fact.listed_on_coingecko = True
                        fact.price_usd = _safe_float(sd.get("usd"))
                        fact.market_cap_usd = _safe_float(sd.get("usd_market_cap"))
                        fact.volume_24h_usd = _safe_float(sd.get("usd_24h_vol"))
                        fact.source = "coingecko_simple_token_price"
                        fact.error = None

            # Дополнительно проверяем ончейн-резервы пула через GeckoTerminal (для нелистингованных long-tail)
            gt_mint = "So11111111111111111111111111111111111111112" if is_native_sol else mint_clean
            gt = client.get(f"{GECKOTERMINAL_BASE}/networks/solana/tokens/{gt_mint}")
            if gt.status_code == 200:
                attrs = ((gt.json().get("data") or {}).get("attributes")) or {}
                if fact.symbol is None:
                    fact.symbol = str(attrs.get("symbol") or "").upper() or None
                if fact.name is None:
                    fact.name = attrs.get("name")
                if fact.price_usd is None:
                    fact.price_usd = _safe_float(attrs.get("price_usd"))
                if fact.fdv_usd is None:
                    fact.fdv_usd = _safe_float(attrs.get("fdv_usd"))
                if fact.volume_24h_usd is None:
                    vol = attrs.get("volume_usd") or {}
                    fact.volume_24h_usd = _safe_float(vol.get("h24"))
                fact.pool_reserve_usd = _safe_float(attrs.get("total_reserve_in_usd"))
                if not fact.listed_on_coingecko:
                    fact.source = "geckoterminal_onchain"
                    # возраст нелистингованного токена: самый ранний пул (свежий токен — частая приманка)
                    gp = client.get(f"{GECKOTERMINAL_BASE}/networks/solana/tokens/{gt_mint}/pools?page=1")
                    if gp.status_code == 200:
                        ts = sorted(str(((x.get("attributes") or {}).get("pool_created_at")) or "") for x in (gp.json().get("data") or []))
                        ts = [x for x in ts if x]
                        fact.first_pool_created = ts[0] if ts else None
    except Exception as exc:
        fact.error = f"{type(exc).__name__}: {exc}"

    return _cache_set(f"cg_token_live:{mint_clean}", fact, ttl_s=120.0)


def fetch_sol_price_usd(*, allow_network: bool = True) -> float | None:
    """Возвращает текущую рыночную цену SOL в USD по CoinGecko."""
    fact = fetch_solana_token_fact("So11111111111111111111111111111111111111112", allow_network=allow_network)
    return fact.price_usd


def detect_token_clone(claimed_symbol: str, actual_mint: str | None = None) -> CloneDetection:
    """Проверяет тикер и адрес mint на омоглифы (USDС с кириллицей) и подмену известного токена."""
    raw_sym = (claimed_symbol or "").strip()
    if not raw_sym:
        return CloneDetection(is_clone=False, claimed_symbol="")

    mixed = has_mixed_or_confusable_script(raw_sym)
    norm_sym = normalize_confusable(raw_sym)

    # Ищем совпадение с эталонными символами Solana на CoinGecko
    canonical = CANONICAL_SOLANA_TOKENS.get(norm_sym)
    if canonical is None:
        # Также проверяем варианты без ведущих символов (например "USDC!" или "W-USDC")
        stripped = "".join(ch for ch in norm_sym if ch.isalnum())
        canonical = CANONICAL_SOLANA_TOKENS.get(stripped)

    if mixed and canonical is not None:
        return CloneDetection(
            is_clone=True,
            claimed_symbol=raw_sym,
            canonical_symbol=canonical["symbol"],
            canonical_mint=canonical["mint"],
            actual_mint=actual_mint,
            reason=(
                f"Homoglyph impersonation: '{raw_sym}' mixes non-ASCII lookalike characters "
                f"to mimic CoinGecko-verified {canonical['symbol']} ({canonical['mint']})."
            ),
        )

    if canonical is not None and actual_mint and actual_mint != canonical["mint"]:
        return CloneDetection(
            is_clone=True,
            claimed_symbol=raw_sym,
            canonical_symbol=canonical["symbol"],
            canonical_mint=canonical["mint"],
            actual_mint=actual_mint,
            reason=(
                f"Counterfeit mint: Blink claims '{raw_sym}' ({canonical['symbol']}), "
                f"but uses unverified mint {actual_mint} instead of real {canonical['mint']}."
            ),
        )

    if mixed:
        return CloneDetection(
            is_clone=True,
            claimed_symbol=raw_sym,
            actual_mint=actual_mint,
            reason=f"Mixed Unicode scripts detected in token symbol '{raw_sym}' (possible homoglyph spoof).",
        )

    return CloneDetection(
        is_clone=False,
        claimed_symbol=raw_sym,
        canonical_symbol=canonical["symbol"] if canonical else None,
        canonical_mint=canonical["mint"] if canonical else None,
        actual_mint=actual_mint,
    )


def evaluate_offered_rate(
    *,
    pay_amount: float,
    pay_mint_fact: TokenMarketFact,
    receive_amount: float | None,
    receive_mint_fact: TokenMarketFact | None,
) -> dict[str, Any] | None:
    """Сравнивает предлагаемый обмен в Blink с эталонной стоимостью CoinGecko."""
    if pay_amount <= 0 or pay_mint_fact.price_usd is None:
        return None
    pay_usd = pay_amount * pay_mint_fact.price_usd
    if receive_amount is None or receive_mint_fact is None:
        return {
            "pay_usd": round(pay_usd, 4),
            "receive_usd": None,
            "deviation_pct": None,
            "anomalous": False,
            "data_attribution": DATA_ATTRIBUTION,
        }
    if receive_mint_fact.price_usd is None:
        return {
            "pay_usd": round(pay_usd, 4),
            "receive_usd": 0.0,
            "deviation_pct": -100.0,
            "anomalous": True,
            "reason": (
                f"Sending ~${pay_usd:,.2f} of verified {pay_mint_fact.symbol or pay_mint_fact.mint} "
                f"for an unlisted token with no CoinGecko market price."
            ),
            "data_attribution": DATA_ATTRIBUTION,
        }
    recv_usd = receive_amount * receive_mint_fact.price_usd
    deviation = ((recv_usd - pay_usd) / pay_usd) * 100.0 if pay_usd > 0 else 0.0
    too_low = deviation <= -15.0  # Потеря >=15% относительно эталона CoinGecko считается грабительской
    unrealistic_bait = deviation >= 25.0  # Нереальная сверхдоходность (+25% и выше) — типичная приманка дрейнеров
    anomalous = too_low or unrealistic_bait
    if too_low:
        reason = f"Swap value mismatch vs CoinGecko: paying ~${pay_usd:,.2f}, receiving ~${recv_usd:,.2f} ({deviation:+.1f}% deviation)."
    elif unrealistic_bait:
        reason = f"Unrealistic return bait vs CoinGecko: promises ~${recv_usd:,.2f} against ~${pay_usd:,.2f} outflow ({deviation:+.1f}% spread)."
    else:
        reason = f"Fair market value vs CoinGecko ({deviation:+.1f}% spread)."
    return {
        "pay_usd": round(pay_usd, 4),
        "receive_usd": round(recv_usd, 4),
        "deviation_pct": round(deviation, 2),
        "anomalous": anomalous,
        "reason": reason,
        "data_attribution": DATA_ATTRIBUTION,
    }


def _safe_float(val: Any) -> float | None:
    if val is None or val == "":
        return None
    try:
        f = float(val)
        return f if f == f else None
    except (TypeError, ValueError):
        return None
