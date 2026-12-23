# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Проверка кошелька только для чтения: какие токены лежат в кошельке, есть ли у них цена на CoinGecko и не клон ли
это известного токена. Ни подписи, ни ключа не нужно — только публичный адрес."""
from __future__ import annotations

import json
import os
import urllib.request
from typing import Any

from solders.pubkey import Pubkey

from .coingecko import detect_token_clone, fetch_solana_token_fact
from .link_guard import decode_json_strict, safe_urlopen
from .solana_tx import DEFAULT_SOLANA_RPC

PROGRAMS = ("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb")


def _rpc(method: str, params: list) -> Any:
    url = (os.environ.get("SOLANA_RPC_URL") or DEFAULT_SOLANA_RPC).strip()
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    rq = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "BlinkShield/0.1"})
    with safe_urlopen(rq, timeout=20) as r:
        d = decode_json_strict(r.read())
    if "error" in d:
        raise ValueError(f"RPC {method}: {d['error'].get('message', d['error'])}")
    return d["result"]


def holdings(address: str) -> list[dict[str, Any]]:
    owner = str(Pubkey.from_string(address.strip()))     # неверный адрес — исключение, до любого сетевого запроса
    out = []
    for prog in PROGRAMS:
        res = _rpc("getTokenAccountsByOwner", [owner, {"programId": prog}, {"encoding": "jsonParsed", "commitment": "confirmed"}])
        for acc in (res or {}).get("value") or []:
            info = (((acc.get("account") or {}).get("data") or {}).get("parsed") or {}).get("info") or {}
            amt = float(((info.get("tokenAmount") or {}).get("uiAmount")) or 0)
            dlg = info.get("delegate")
            if amt > 0 or dlg:
                out.append({"mint": info.get("mint"), "amount": amt, "program": "Token-2022" if prog.startswith("Tokenz") else "SPL Token",
                            "account": acc.get("pubkey"), "delegate": dlg,
                            "delegated_amount": float(((info.get("delegatedAmount") or {}).get("uiAmount")) or 0) if dlg else 0})
    return out


def scan_wallet(address: str, *, max_tokens: int = 12, holdings_fn=holdings, fact_fn=fetch_solana_token_fact,
                clone_fn=detect_token_clone) -> dict[str, Any]:
    rows = []
    hs = holdings_fn(address)
    for h in hs[:max_tokens]:
        f = fact_fn(h["mint"])
        c = clone_fn(f.symbol or "", h["mint"]) if f.symbol else None
        value = round(h["amount"] * f.price_usd, 2) if f.price_usd else None
        if c is not None and c.is_clone:
            status, say = "CLONE", f"Fake {c.canonical_symbol or f.symbol}: the real one has a different address. Do not buy more, do not trust its price."
        elif not f.listed_on_coingecko and not f.price_usd:
            status, say = "UNKNOWN", "Not on CoinGecko and no market price: you may not be able to sell it."
        else:
            status, say = "OK", "Listed with a market price on CoinGecko / GeckoTerminal."
        rows.append({"mint": h["mint"], "symbol": f.symbol, "name": f.name, "amount": h["amount"], "value_usd": value,
                     "listed_on_coingecko": f.listed_on_coingecko, "status": status, "plain_words": say, "program": h["program"]})
    approvals = [{"mint": h["mint"], "token_account": h.get("account"), "delegate": h["delegate"], "amount": h.get("delegated_amount"),
                  "how_to_revoke": f"spl-token revoke {h.get('account')}  (or use your wallet's revoke / token approvals screen)"}
                 for h in hs if h.get("delegate")]
    order = {"CLONE": 0, "UNKNOWN": 1, "OK": 2}
    rows.sort(key=lambda r: (order[r["status"]], -(r["value_usd"] or 0)))
    return {"address": address.strip(), "tokens_found": len(hs), "tokens_checked": len(rows), "rows": rows, "approvals": approvals,
            "data_attribution": "Data provided by CoinGecko (https://www.coingecko.com) · On-chain data provided by GeckoTerminal (https://www.geckoterminal.com)"}
