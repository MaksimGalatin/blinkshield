# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Ядро инспектора BlinkShield: проверка Action-полей, декодирование Solana tx, CoinGecko-истина и PQ-квитанция."""
from __future__ import annotations

import os

import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse

from solders.pubkey import Pubkey

from .coingecko import (
    CANONICAL_SOLANA_TOKENS,
    DATA_ATTRIBUTION,
    TokenMarketFact,
    detect_token_clone,
    evaluate_offered_rate,
    fetch_sol_price_usd,
    fetch_solana_token_fact,
)
from .demos import ACTION_SCENARIOS, DEFAULT_DEMO_USER, get_action_metadata, post_action_transaction
from .link_guard import assert_safe_public_url, resolve_actions_json_url, safe_fetch_json, unwrap_blink_url
from .proof import sign_report
from .sanitizer import scan_action_texts
from .solana_tx import decode_solana_transaction, simulate_solana_transaction

# Регулярное выражение для поиска заявленных тикеров рядом с цифрами (например "500 USDC", "185 USDС")
CLAIMED_TOKEN_RE = re.compile(r"\b(\d+(?:[.,]\d+)?)\s*([A-Za-zА-Яа-яЁё0-9$]{2,12})\b")
PROMISE_FREE_RE = re.compile(
    r"\b(free|airdrop|claim|reward|bonus|zero\s*cost|gasless|бесплатно|аирдроп|подарок|без\s+комиссии)\b",
    re.IGNORECASE,
)


def _extract_claimed_tokens(text_blob: str) -> list[tuple[float, str]]:
    """Вытаскивает пары (сумма, тикер) из текста заголовка/описания/кнопки Blink."""
    found: list[tuple[float, str]] = []
    skip_words = {"SOLANA", "DAYS", "MINUTES", "HOURS", "TX", "STEP", "V2", "FEE"}
    for num_str, sym in CLAIMED_TOKEN_RE.findall(text_blob or ""):
        clean_sym = sym.strip("$")
        if clean_sym.upper() in skip_words or clean_sym.isdigit():
            continue
        try:
            amt = float(num_str.replace(",", "."))
        except ValueError:
            continue
        found.append((amt, clean_sym))
    return found



SOL_MINT = "So11111111111111111111111111111111111111112"


def _exit_check(report: dict[str, Any], market_facts: dict[str, dict[str, Any]], allow_network: bool) -> None:
    """Можно ли продать токен из транзакции обратно: котировка Jupiter токен → SOL на ~$20 по цене CoinGecko.
    Нет маршрута — CAUTION; потеря больше половины — BLOCK (скрытая комиссия или ловушка). Без сети — пропуск."""
    from .typosquat import lookalike
    lk = lookalike(str(report.get("source_url") or ""))
    if lk:
        report.setdefault("reasons", []).append({"severity": "critical", "category": "lookalike_domain",
            "message": f"The link's site {lk['domain']} imitates {lk['looks_like']}: a phishing look-alike."})
        report["verdict"], report["traffic_light"] = "BLOCK", "RED"
        report["risk_score"] = max(int(report.get("risk_score") or 0), 95)
    else:
        from urllib.parse import urlparse as _up
        from .typosquat import KNOWN, _registrable
        h = (_up(str(report.get("source_url") or "")).hostname or "").lower()
        if h and _registrable(h) in KNOWN:
            report.setdefault("reasons", []).append({"severity": "info", "category": "known_project_domain",
                "message": f"The link is served by {_registrable(h)}, a well-known Solana project. BlinkShield still checks what it asks you to sign."})
        elif h and allow_network and not h.endswith(("vercel.app", "localhost")) and not h.replace(".", "").isdigit():
            from .extras import domain_age_days
            age = domain_age_days(_registrable(h))
            if age is not None and age < 30:
                report.setdefault("reasons", []).append({"severity": "warning", "category": "new_domain",
                    "message": f"The link's site {_registrable(h)} was registered {age} days ago: phishing sites are usually brand new."})
                if report.get("verdict") == "ALLOW":
                    report["verdict"], report["traffic_light"] = "CAUTION", "YELLOW"
    try:
        from .extras import program_labels
        ids = [i.get("program_id") for i in ((report.get("transaction_analysis") or {}).get("instructions") or []) if i.get("program_id")]
        if ids:
            report["program_labels"] = program_labels(ids, allow_network=allow_network)
    except Exception:
        pass
    mints = [m for m in ((report.get("transaction_analysis") or {}).get("token_mints") or []) if m and m != SOL_MINT]
    if not allow_network or not mints:
        return
    _token2022_check(report, mints[:3])
    _coingecko_token_card(report, mints[:3])
    from urllib.parse import urlencode
    from .link_guard import safe_fetch_json
    sol_price = (report.get("summary_metrics") or {}).get("sol_price_usd")
    out = []
    for m in mints[:3]:
        f = market_facts.get(m) or {}
        dec = f.get("decimals")
        if dec is None:  # знаки после запятой берём из самой инструкции перевода токена
            dec = next((i.get("details", {}).get("decimals") for i in (report.get("transaction_analysis") or {}).get("instructions", [])
                        if (i.get("details") or {}).get("mint") == m and (i.get("details") or {}).get("decimals") is not None), None)
        price = f.get("price_usd")
        if not price or dec is None:
            out.append({"mint": m, "checked": False, "reason": "no CoinGecko price to size a test sale"})
            continue
        q = urlencode({"inputMint": m, "outputMint": SOL_MINT, "amount": int(round(20 / price * 10 ** int(dec))), "slippageBps": 100})
        try:
            status, d = safe_fetch_json("https://lite-api.jup.ag/swap/v1/quote?" + q, timeout_s=8.0)
            got = int(d["outAmount"]) / 1e9 * sol_price if (status == 200 and d.get("outAmount") and sol_price) else None
        except Exception:
            got = None
        loss = round((20 - got) / 20 * 100, 1) if got is not None else None
        out.append({"mint": m, "checked": True, "routable": got is not None, "loss_pct": loss})
    report["exit_check"] = out
    rs = report.setdefault("reasons", [])
    from datetime import datetime as _dt, timezone as _tz
    for m in mints[:3]:
        created = (market_facts.get(m) or {}).get("first_pool_created")
        if created:
            try:
                hours = (_dt.now(_tz.utc) - _dt.fromisoformat(created.replace("Z", "+00:00"))).total_seconds() / 3600
            except ValueError:
                continue
            if hours < 24:
                rs.append({"severity": "warning", "category": "brand_new_token",
                           "message": f"This token's first market appeared {hours:.0f} hours ago: most new tokens lose their liquidity within a day."})
                if report["verdict"] == "ALLOW":
                    report["verdict"], report["traffic_light"] = "CAUTION", "YELLOW"
    for x in out:
        if x.get("checked") and not x.get("routable"):
            rs.append({"severity": "warning", "category": "cannot_sell_back",
                       "message": "No route on Jupiter to sell this token back to SOL: you may not be able to exit."})
            if report["verdict"] == "ALLOW":
                report["verdict"], report["traffic_light"] = "CAUTION", "YELLOW"
        elif x.get("loss_pct") is not None and x["loss_pct"] > 50:
            rs.append({"severity": "critical", "category": "cannot_sell_back",
                       "message": f"Selling $20 of this token back returns only {100 - x['loss_pct']:.0f}% of its CoinGecko value: hidden fee or trap."})
            report["verdict"], report["traffic_light"] = "BLOCK", "RED"
            report["risk_score"] = max(int(report.get("risk_score") or 0), 90)


def _known_bad_and_quote(report: dict[str, Any], tx_obj: Any, market_facts: dict[str, dict[str, Any]],
                         pay_amt: float, recv_mint: Any, recv_amt: Any, allow_network: bool) -> None:
    """Известный адрес мошенника среди счетов транзакции — BLOCK. Курс Blink против Jupiter за те же SOL."""
    from .extras import blocklist_hits, jupiter_compare
    rs = report.setdefault("reasons", [])
    for hit in blocklist_hits(list(getattr(tx_obj, "account_keys", []) or [])):
        rs.append({"severity": "critical", "category": "known_bad_address",
                   "message": f"The transaction sends to {hit['address'][:6]}…, an address BlinkShield already caught: {hit.get('label', 'known drainer')}."})
        report["verdict"], report["traffic_light"] = "BLOCK", "RED"
        report["risk_score"] = max(int(report.get("risk_score") or 0), 98)
    if not allow_network or not recv_mint or recv_amt is None or pay_amt <= 0:
        return
    dec = (market_facts.get(recv_mint) or {}).get("decimals")
    cmp_ = jupiter_compare(pay_amt, str(recv_mint), float(recv_amt), dec) if dec is not None else None
    if not cmp_:
        return
    report["jupiter_quote"] = cmp_
    d = cmp_["diff_pct"]
    if d < -50:
        rs.append({"severity": "critical", "category": "worse_than_jupiter",
                   "message": f"The Blink gives you {abs(d):.0f}% less than Jupiter for the same SOL."})
        report["verdict"], report["traffic_light"] = "BLOCK", "RED"
    elif d < -3:
        rs.append({"severity": "warning", "category": "worse_than_jupiter",
                   "message": f"The Blink gives you {abs(d):.1f}% less than Jupiter for the same SOL: you can swap cheaper."})
        if report["verdict"] == "ALLOW":
            report["verdict"], report["traffic_light"] = "CAUTION", "YELLOW"
    elif d > 20:
        rs.append({"severity": "warning", "category": "too_good_vs_jupiter",
                   "message": f"The Blink promises {d:.0f}% more than Jupiter can deliver: too good to be true."})
        if report["verdict"] == "ALLOW":
            report["verdict"], report["traffic_light"] = "CAUTION", "YELLOW"
    else:
        rs.append({"severity": "info", "category": "matches_jupiter",
                   "message": f"The Blink's rate is within {abs(d):.1f}% of Jupiter's quote."})


def _coingecko_token_card(report: dict[str, Any], mints: list[str]) -> None:
    """Карточка безопасности CoinGecko onchain по каждому токену транзакции: honeypot, доля разработчика,
    доля 10 крупнейших держателей, GT Score. Нет ответа — ничего не добавляем (не гадаем)."""
    from .link_guard import safe_fetch_json
    rs = report.setdefault("reasons", [])
    cards = []
    for m in mints:
        try:
            st, d = safe_fetch_json(f"https://api.geckoterminal.com/api/v2/networks/solana/tokens/{m}/info", timeout_s=8.0)
        except Exception:
            continue
        a = ((d or {}).get("data") or {}).get("attributes") or {} if st == 200 else {}
        if not a:
            continue
        def _num(x):
            try:
                return None if x is None else float(x)
            except (TypeError, ValueError):
                return None
        card = {"mint": m, "symbol": a.get("symbol"), "gt_score": _num(a.get("gt_score")),
                "holders": (a.get("holders") or {}).get("count"),
                "top10_pct": _num(((a.get("holders") or {}).get("distribution_percentage") or {}).get("top_10")),
                "developer_pct": _num(a.get("developer_holding_percentage")), "honeypot": a.get("is_honeypot")}
        cards.append(card)
        sym = card["symbol"] or m[:6]
        if str(card["honeypot"]).lower() == "yes":
            rs.append({"severity": "critical", "category": "coingecko_honeypot",
                       "message": f"CoinGecko on-chain data marks {sym} as a honeypot: it can be bought but not sold."})
            report["verdict"], report["traffic_light"] = "BLOCK", "RED"
            report["risk_score"] = max(int(report.get("risk_score") or 0), 95)
        if card["developer_pct"] is not None and card["developer_pct"] > 20:
            rs.append({"severity": "warning", "category": "developer_holds_a_lot",
                       "message": f"The developer of {sym} still holds {card['developer_pct']:.0f}% of it (CoinGecko on-chain)."})
            if report["verdict"] == "ALLOW":
                report["verdict"], report["traffic_light"] = "CAUTION", "YELLOW"
        if card["top10_pct"] is not None and card["top10_pct"] > 90:
            rs.append({"severity": "warning", "category": "few_holders_own_it",
                       "message": f"10 wallets hold {card['top10_pct']:.0f}% of {sym} (CoinGecko on-chain): they can crash the price."})
            if report["verdict"] == "ALLOW":
                report["verdict"], report["traffic_light"] = "CAUTION", "YELLOW"
    if cards:
        report["coingecko_token_cards"] = cards


def _token2022_check(report: dict[str, Any], mints: list[str]) -> None:
    """Опасные расширения Token-2022 у токенов транзакции: постоянный делегат может забрать токены, хук — запретить продажу."""
    import json as _json
    import os as _os
    import urllib.request as _u
    from .link_guard import decode_json_strict, safe_urlopen
    from .solana_tx import DEFAULT_SOLANA_RPC
    url = (_os.environ.get("SOLANA_RPC_URL") or DEFAULT_SOLANA_RPC).strip()
    try:
        body = _json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getMultipleAccounts", "params": [mints, {"encoding": "jsonParsed"}]}).encode()
        with safe_urlopen(_u.Request(url, data=body, headers={"Content-Type": "application/json"}), timeout=10) as r:
            vals = (decode_json_strict(r.read()).get("result") or {}).get("value") or []
    except Exception:
        return
    rs = report.setdefault("reasons", [])
    for m, v in zip(mints, vals):
        exts = ((((v or {}).get("data") or {}).get("parsed") or {}).get("info") or {}).get("extensions") or []
        names = {e.get("extension"): (e.get("state") or {}) for e in exts}
        if (names.get("permanentDelegate") or {}).get("delegate"):
            rs.append({"severity": "critical", "category": "token2022_permanent_delegate",
                       "message": "This token has a permanent delegate: its issuer can move or burn your tokens at any time."})
            report["verdict"], report["traffic_light"] = "BLOCK", "RED"
        if (names.get("transferHook") or {}).get("programId"):
            rs.append({"severity": "warning", "category": "token2022_transfer_hook",
                       "message": "This token runs a program on every transfer: it can block you from selling."})
            if report["verdict"] == "ALLOW":
                report["verdict"], report["traffic_light"] = "CAUTION", "YELLOW"

def _build_reasons_and_verdict(
    *,
    action_fields: dict[str, str],
    text_scan_dict: dict[str, Any],
    tx_info: dict[str, Any],
    clones: list[dict[str, Any]],
    market_facts: dict[str, dict[str, Any]],
    rate_check: dict[str, Any] | None,
) -> tuple[str, str, int, list[dict[str, str]]]:
    """Сводит все проверки в единый понятный светофор: GREEN/ALLOW, YELLOW/CAUTION, RED/BLOCK."""
    risk_score = 0
    reasons: list[dict[str, str]] = []

    # 1. Скрытые промпт-инъекции или невидимые теги в тексте/Memo
    for f in text_scan_dict.get("findings") or []:
        sev = f["severity"]
        risk_score += 75 if sev == "critical" else (55 if sev == "high" else 25)
        reasons.append(
            {
                "severity": sev,
                "category": "prompt_injection_or_obfuscation",
                "message": f"Hidden instruction / obfuscation in '{f['field']}': {f['matched']}",
            }
        )

    # 2. Критические инструкции Solana (SetAuthority, Approve, Assign, крупный перевод)
    for ix in tx_info.get("instructions") or []:
        kind = ix.get("kind")
        if kind == "token_set_authority":
            risk_score += 90
            reasons.append(
                {
                    "severity": "critical",
                    "category": "authority_hijack",
                    "message": ix["summary"],
                }
            )
        elif kind == "system_assign":
            risk_score += 90
            reasons.append(
                {
                    "severity": "critical",
                    "category": "account_owner_hijack",
                    "message": ix["summary"],
                }
            )
        elif kind == "token_approve_delegate":
            unlimited = bool((ix.get("details") or {}).get("unlimited_like"))
            risk_score += 70 if unlimited else 35
            reasons.append(
                {
                    "severity": "critical" if unlimited else "caution",
                    "category": "token_delegate_approval",
                    "message": ix["summary"],
                }
            )
        elif kind == "token_close_account":
            risk_score += 30
            reasons.append(
                {
                    "severity": "caution",
                    "category": "close_account_rent_drain",
                    "message": ix["summary"],
                }
            )
        elif ix.get("risk_level") == "caution" and kind == "external_program_call":
            risk_score += 25
            reasons.append(
                {
                    "severity": "caution",
                    "category": "unverified_program",
                    "message": ix["summary"],
                }
            )

    # 3. Несоответствие обещания "бесплатно / аирдроп / верификация" и реального вывода SOL
    full_text = " ".join(v for v in action_fields.values() if v)
    sol_outflows = tx_info.get("sol_outflows") or []
    total_sol_out = sum(float(x.get("sol") or 0.0) for x in sol_outflows)
    promises_free = bool(PROMISE_FREE_RE.search(full_text))

    if promises_free and total_sol_out > 0.005:
        risk_score += 85
        reasons.append(
            {
                "severity": "critical",
                "category": "bait_and_switch_drainer",
                "message": (
                    f"Deceptive Blink: text promises a free/claimable reward, "
                    f"but raw bytecode transfers {total_sol_out:.4f} SOL out of your wallet."
                ),
            }
        )
    elif total_sol_out >= 0.25 and not rate_check:
        risk_score += 65
        reasons.append(
            {
                "severity": "critical",
                "category": "large_unexplained_sol_outflow",
                "message": f"Transaction sends {total_sol_out:.4f} SOL to external address with no verifiable asset return.",
            }
        )

    # 4. Токены-клоны и омоглифы против эталона CoinGecko
    for cl in clones:
        if cl.get("is_clone"):
            risk_score += 85
            reasons.append(
                {
                    "severity": "critical",
                    "category": "token_clone_or_homoglyph",
                    "message": cl.get("reason") or "Token impersonation detected against CoinGecko catalog.",
                }
            )

    # 5. Рыночный курс и листинг по данным CoinGecko
    if rate_check and rate_check.get("anomalous"):
        risk_score += 70
        reasons.append(
            {
                "severity": "critical",
                "category": "coingecko_rate_or_listing_mismatch",
                "message": rate_check.get("reason") or "Anomalous swap value vs CoinGecko.",
            }
        )

    for mint, mf in market_facts.items():
        if mint == CANONICAL_SOLANA_TOKENS["SOL"]["mint"]:
            continue
        if not mf.get("listed_on_coingecko"):
            reserve = mf.get("pool_reserve_usd")
            if reserve is not None and reserve < 5000.0:
                risk_score += 45
                reasons.append(
                    {
                        "severity": "high",
                        "category": "thin_unlisted_pool",
                        "message": f"Mint {mint[:10]}... is NOT listed on CoinGecko and pool reserve is only ${reserve:,.2f}.",
                    }
                )
            elif total_sol_out >= 0.2:
                risk_score += 40
                reasons.append(
                    {
                        "severity": "high",
                        "category": "unlisted_token_for_sol",
                        "message": f"Mint {mint[:10]}... has no CoinGecko listing while sending {total_sol_out:.4f} SOL.",
                    }
                )

    risk_score = min(100, risk_score)
    if risk_score >= 60 or any(r["severity"] == "critical" for r in reasons):
        verdict, light = "BLOCK", "RED"
    elif risk_score >= 25 or any(r["severity"] in ("high", "caution") for r in reasons):
        verdict, light = "CAUTION", "YELLOW"
    else:
        verdict, light = "ALLOW", "GREEN"
        if not reasons:
            sol_txt = f" ({total_sol_out:.4f} SOL)" if total_sol_out > 0 else ""
            reasons.append(
                {
                    "severity": "info",
                    "category": "verified_clean",
                    "message": f"No dangerous instructions, no prompt injections, and all token facts match CoinGecko{sol_txt}.",
                }
            )

    return verdict, light, risk_score, reasons


def inspect_action_bundle(
    *,
    source_url: str,
    action_json: dict[str, Any],
    tx_base64: str,
    wallet_address: str = DEFAULT_DEMO_USER,
    post_message: str | None = None,
    offered_meta: dict[str, Any] | None = None,
    simulate: bool = True,
    allow_network: bool = True,
    rpc_url: str | None = None,
) -> dict[str, Any]:
    """Выполняет полный разбор уже полученного Action JSON + транзакции base64 и подписывает отчёт."""
    # 1. Декодируем байт-код транзакции Solana
    tx_obj = decode_solana_transaction(tx_base64)
    tx_dict = tx_obj.to_dict()

    # 2. При необходимости выполняем реальную симуляцию без подписи на Solana RPC
    if simulate and allow_network:
        tx_dict["simulation"] = simulate_solana_transaction(tx_base64, tx_obj.account_keys, rpc_url=rpc_url)
    else:
        tx_dict["simulation"] = {"executed": False, "skipped": True}

    # 3. Собираем все текстовые поля Action + ончейн Memo и прогоняем санитайзер инъекций
    action_fields: dict[str, str] = {
        "title": str(action_json.get("title") or ""),
        "label": str(action_json.get("label") or ""),
        "description": str(action_json.get("description") or ""),
    }
    if post_message:
        action_fields["post_message"] = str(post_message)

    links = (action_json.get("links") or {}).get("actions") or []
    for i, item in enumerate(links):
        if isinstance(item, dict) and item.get("label"):
            action_fields[f"button[{i}].label"] = str(item["label"])
        for j, p in enumerate((item.get("parameters") or []) if isinstance(item, dict) else []):
            if isinstance(p, dict) and p.get("label"):
                action_fields[f"button[{i}].param[{j}]"] = str(p["label"])

    for i, memo_txt in enumerate(tx_obj.memos):
        action_fields[f"tx.memo[{i}]"] = memo_txt

    text_scan = scan_action_texts(action_fields).to_dict()

    # 4. Проверяем символы токенов на омоглифы / клоны и тянем факты CoinGecko
    clones: list[dict[str, Any]] = []
    market_facts: dict[str, dict[str, Any]] = {}

    # Запрашиваем цену SOL как базовую единицу оценки
    sol_mint = CANONICAL_SOLANA_TOKENS["SOL"]["mint"]
    sol_fact = fetch_solana_token_fact(sol_mint, allow_network=allow_network)
    market_facts[sol_mint] = sol_fact.to_dict()

    for m in tx_obj.token_mints:
        if m not in market_facts:
            market_facts[m] = fetch_solana_token_fact(m, allow_network=allow_network).to_dict()

    # Проверяем явно заявленные символы из сценария или из текста Blink
    meta = offered_meta or {}
    if meta.get("offered_receive_symbol") or meta.get("offered_receive_mint"):
        sym = str(meta.get("offered_receive_symbol") or "")
        rmint = meta.get("offered_receive_mint")
        if rmint and rmint not in market_facts:
            market_facts[rmint] = fetch_solana_token_fact(rmint, allow_network=allow_network).to_dict()
        cd = detect_token_clone(sym, rmint)
        if cd.is_clone or cd.canonical_symbol:
            clones.append(cd.to_dict())

    combined_text = " ".join(filter(None, [action_fields.get("title"), action_fields.get("label"), action_fields.get("description")]))
    seen_syms: set[str] = {str(meta.get("offered_receive_symbol") or "")}
    for _, sym in _extract_claimed_tokens(combined_text):
        if sym in seen_syms:
            continue
        seen_syms.add(sym)
        matched_mint = tx_obj.token_mints[0] if len(tx_obj.token_mints) == 1 else None
        cd = detect_token_clone(sym, matched_mint)
        if cd.is_clone:
            clones.append(cd.to_dict())

    # 5. Сверяем курс обмена / перевода с эталоном CoinGecko
    rate_check: dict[str, Any] | None = None
    pay_amt = float(meta.get("offered_pay_amount") or 0.0)
    if pay_amt <= 0:
        pay_amt = sum(float(x.get("sol") or 0.0) for x in tx_obj.sol_outflows)
    recv_mint = meta.get("offered_receive_mint")
    recv_amt = meta.get("offered_receive_amount")
    if pay_amt > 0 and recv_mint:
        recv_fact_dict = market_facts.get(recv_mint)
        recv_fact = TokenMarketFact(**{k: v for k, v in recv_fact_dict.items()}) if recv_fact_dict else None
        rate_check = evaluate_offered_rate(
            pay_amount=pay_amt,
            pay_mint_fact=sol_fact,
            receive_amount=float(recv_amt) if recv_amt is not None else None,
            receive_mint_fact=recv_fact,
        )

    # 6. Выносим вердикт светофора и собираем подписанный отчёт
    verdict, traffic_light, risk_score, reasons = _build_reasons_and_verdict(
        action_fields=action_fields,
        text_scan_dict=text_scan,
        tx_info=tx_dict,
        clones=clones,
        market_facts=market_facts,
        rate_check=rate_check,
    )

    sol_out_total = round(sum(float(x.get("sol") or 0.0) for x in tx_obj.sol_outflows), 9)
    sol_usd = round(sol_out_total * sol_fact.price_usd, 2) if (sol_fact.price_usd and sol_out_total > 0) else None

    report: dict[str, Any] = {
        "schema": "blinkshield.report.v1",
        "inspected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_url": source_url,
        "wallet_address": wallet_address,
        "verdict": verdict,
        "traffic_light": traffic_light,
        "risk_score": risk_score,
        "reasons": reasons,
        "summary_metrics": {
            "sol_outflow": sol_out_total,
            "sol_outflow_usd": sol_usd,
            "sol_price_usd": sol_fact.price_usd,
            "instruction_count": len(tx_obj.instructions),
            "text_findings_count": len(text_scan["findings"]),
            "clones_detected": sum(1 for c in clones if c.get("is_clone")),
        },
        "action_preview": {
            "safe_title": text_scan["sanitized_fields"].get("title", action_fields.get("title", "")),
            "safe_label": text_scan["sanitized_fields"].get("label", action_fields.get("label", "")),
            "safe_description": text_scan["sanitized_fields"].get("description", action_fields.get("description", "")),
            "icon": action_json.get("icon"),
        },
        "text_security": text_scan,
        "transaction_analysis": tx_dict,
        "coingecko_truth": {
            "sol_price_usd": sol_fact.price_usd,
            "rate_evaluation": rate_check,
            "clones": clones,
            "tokens": market_facts,
            "data_attribution": DATA_ATTRIBUTION,
        },
        "data_attribution": DATA_ATTRIBUTION,
    }
    _known_bad_and_quote(report, tx_obj, market_facts, pay_amt, recv_mint, recv_amt, allow_network)
    _exit_check(report, market_facts, allow_network)
    report["receipt"] = sign_report(report)
    return report


def inspect_demo_scenario(
    slug: str,
    *,
    wallet_address: str = DEFAULT_DEMO_USER,
    simulate: bool = True,
    allow_network: bool = True,
    source_url: str | None = None,
) -> dict[str, Any]:
    """Инспектирует один из встроенных живых сценариев Blink через реальные транзакции solders."""
    if slug not in ACTION_SCENARIOS:
        raise ValueError(f"Unknown scenario '{slug}'. Available: {', '.join(ACTION_SCENARIOS)}")
    sc = ACTION_SCENARIOS[slug]
    acct = (wallet_address or DEFAULT_DEMO_USER).strip()
    Pubkey.from_string(acct)
    action_json = get_action_metadata(slug)
    post_res = post_action_transaction(slug, acct)
    return inspect_action_bundle(
        source_url=source_url or f"https://blinkshield.local/api/actions/{slug}",
        action_json=action_json,
        tx_base64=post_res["transaction"],
        wallet_address=acct,
        post_message=post_res.get("message"),
        offered_meta=sc,
        simulate=simulate,
        allow_network=allow_network,
    )


def _own_hosts(self_host: str | None) -> set[str]:
    """Свои домены, чьи демо-сценарии разбираются без сети. Заголовок Host присылает клиент, поэтому
    ему верим только для локального запуска; боевые домены заданы явно (BLINKSHIELD_OWN_HOSTS)."""
    own = {h.strip().lower() for h in os.environ.get("BLINKSHIELD_OWN_HOSTS", "blinkshield.vercel.app").split(",") if h.strip()}
    if self_host and self_host.lower() in ("127.0.0.1", "localhost"):
        own.add(self_host.lower())
    return own


def inspect_blink_url(
    raw_url: str,
    *,
    wallet_address: str = DEFAULT_DEMO_USER,
    simulate: bool = True,
    allow_network: bool = True,
    self_host: str | None = None,
) -> dict[str, Any]:
    """Принимает любую внешнюю ссылку Blink/Action, достаёт Action GET/POST и проводит полную проверку."""
    target = unwrap_blink_url(raw_url)
    acct = (wallet_address or DEFAULT_DEMO_USER).strip()
    Pubkey.from_string(acct)
    # поддельный домен известного проекта: блокируем сразу, не обращаясь к нему по сети
    from .typosquat import lookalike
    lk = lookalike(target.action_url)
    if lk:
        report = {"schema": "blinkshield.report.v1", "inspected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "source_url": target.action_url, "wallet_address": acct, "verdict": "BLOCK", "traffic_light": "RED", "risk_score": 95,
                  "reasons": [{"severity": "critical", "category": "lookalike_domain",
                               "message": f"The link's site {lk['domain']} imitates {lk['looks_like']}: a phishing look-alike. It was not contacted."}],
                  "summary_metrics": {"sol_outflow": 0, "sol_outflow_usd": None, "sol_price_usd": None, "instruction_count": 0,
                                      "text_findings_count": 0, "clones_detected": 0},
                  "action_preview": {}, "text_security": {}, "transaction_analysis": {"instructions": [], "token_mints": []},
                  "coingecko_truth": {"data_attribution": DATA_ATTRIBUTION}, "data_attribution": DATA_ATTRIBUTION}
        report["receipt"] = sign_report(report)
        return report

    # Всегда сначала прогоняем SSRF-фильтр (блокирует 127.0.0.1, localhost, приватные IP), даже для /api/actions/*
    assert_safe_public_url(target.action_url)

    # Если ссылка указывает на встроенный маршрут /api/actions/<slug> текущего хоста — обслуживаем напрямую без самодедлока
    parsed = urlparse(target.action_url)
    if parsed.path.startswith("/api/actions/"):
        slug = parsed.path.split("/api/actions/", 1)[1].strip("/")
        if slug in ACTION_SCENARIOS and target.host in _own_hosts(self_host):
            return inspect_demo_scenario(
                slug,
                wallet_address=acct,
                simulate=simulate,
                allow_network=allow_network,
                source_url=target.action_url,
            )

    if not allow_network:
        raise RuntimeError("External requests are disabled in offline mode.")

    resolved_action_url = target.action_url
    try:
        status_get, action_json = safe_fetch_json(resolved_action_url, method="GET")
    except ValueError as orig_exc:
        # Если передана веб-страница Blink (например tiplink.io/blinks/donate), пробуем стандартный actions.json сайта
        mapped_url = resolve_actions_json_url(resolved_action_url)
        if not mapped_url or mapped_url == resolved_action_url:
            raise orig_exc
        resolved_action_url = mapped_url
        status_get, action_json = safe_fetch_json(resolved_action_url, method="GET")
    if status_get >= 400:
        raise ValueError(f"The Action link answered with HTTP {status_get}.")

    # Определяем целевой URL для POST-запроса (из links.actions[0].href или сам resolved_action_url)
    post_href = resolved_action_url
    post_body: dict[str, Any] = {"account": acct}
    actions_list = (action_json.get("links") or {}).get("actions") or []
    if isinstance(actions_list, list) and actions_list:
        first = actions_list[0]
        if isinstance(first, dict):
            raw_href = str(first.get("href") or "")
            placeholders = set(re.findall(r"\{([^}]+)\}", raw_href))
            if raw_href:
                candidate = re.sub(r"\{[^}]+\}", "0.1", raw_href)
                post_href = urljoin(resolved_action_url, candidate)
            extra_params = first.get("parameters") or []
            if isinstance(extra_params, list):
                data_fields: dict[str, Any] = {}
                for p in extra_params:
                    if not isinstance(p, dict) or not p.get("name"):
                        continue
                    pname = str(p["name"])
                    if pname in placeholders:
                        continue
                    ptype = str(p.get("type") or "text").lower()
                    data_fields[pname] = "0.1" if ptype == "number" or pname == "amount" else "BlinkShield pre-sign check"
                if data_fields:
                    post_body["data"] = data_fields

    # Если Action помечен disabled=true (как например Jupiter когда swap отключен), фиксируем это честно
    if action_json.get("disabled") and not actions_list:
        sol_price = fetch_sol_price_usd(allow_network=allow_network)
        scan = scan_action_texts(
            {
                "title": str(action_json.get("title") or ""),
                "label": str(action_json.get("label") or ""),
                "description": str(action_json.get("description") or ""),
                "error": str((action_json.get("error") or {}).get("message") or ""),
            }
        ).to_dict()
        report = {
            "schema": "blinkshield.report.v1",
            "inspected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source_url": resolved_action_url,
            "wallet_address": acct,
            "verdict": "CAUTION" if scan["clean"] else "BLOCK",
            "traffic_light": "YELLOW" if scan["clean"] else "RED",
            "risk_score": 30 if scan["clean"] else 80,
            "reasons": [
                {
                    "severity": "caution",
                    "category": "action_disabled_by_provider",
                    "message": f"External Blink returned disabled=true ({(action_json.get('error') or {}).get('message') or 'no transaction provided'}).",
                }
            ],
            "action_preview": {
                "safe_title": scan["sanitized_fields"].get("title", ""),
                "safe_label": scan["sanitized_fields"].get("label", ""),
                "safe_description": scan["sanitized_fields"].get("description", ""),
                "icon": action_json.get("icon"),
            },
            "text_security": scan,
            "transaction_analysis": {"instructions": [], "simulation": {"executed": False}},
            "coingecko_truth": {"sol_price_usd": sol_price, "data_attribution": DATA_ATTRIBUTION},
            "data_attribution": DATA_ATTRIBUTION,
        }
        _exit_check(report, {}, allow_network)
        report["receipt"] = sign_report(report)
        return report

    status_post, post_data = safe_fetch_json(post_href, method="POST", json_body=post_body)
    if status_post >= 400:
        raise ValueError(f"The Action {post_href} answered with HTTP {status_post}: {post_data.get('message') or post_data}")

    if str(post_data.get("type") or "").lower() == "message":   # Actions 2.4: Blink просит подписать сообщение
        from .extras import inspect_sign_message
        rep = inspect_sign_message(post_data.get("data"), expected_host=urlparse(resolved_action_url).hostname or "", wallet_address=acct)
        rep["source_url"] = resolved_action_url
        rep["wallet_address"] = acct
        rep["data_attribution"] = DATA_ATTRIBUTION
        rep["receipt"] = sign_report(rep)
        return rep
    tx_b64 = post_data.get("transaction")
    if not tx_b64 or not isinstance(tx_b64, str):
        raise ValueError("The Action answer has no 'transaction' field.")

    return inspect_action_bundle(
        source_url=resolved_action_url,
        action_json=action_json,
        tx_base64=tx_b64,
        wallet_address=acct,
        post_message=post_data.get("message"),
        simulate=simulate,
        allow_network=allow_network,
    )


def inspect_raw_transaction(
    tx_base64: str,
    *,
    claimed_title: str = "",
    claimed_description: str = "",
    wallet_address: str = DEFAULT_DEMO_USER,
    simulate: bool = True,
    allow_network: bool = True,
) -> dict[str, Any]:
    """Проверяет любую сырую base64-транзакцию Solana напрямую (даже без Action URL)."""
    fake_action = {
        "type": "action",
        "title": claimed_title or "Direct Solana Transaction Inspection",
        "label": "Inspect Raw Bytecode",
        "description": claimed_description or "Pre-sign inspection of user-supplied raw Solana transaction.",
    }
    return inspect_action_bundle(
        source_url="raw-tx://solana-base64",
        action_json=fake_action,
        tx_base64=tx_base64,
        wallet_address=wallet_address,
        simulate=simulate,
        allow_network=allow_network,
    )


def run_adversarial_suite(*, allow_network: bool = False) -> dict[str, Any]:
    """Прогоняет встроенный пакет сценариев атак и честных Blinks для воспроизводимого бенчмарка."""
    results: list[dict[str, Any]] = []
    attacks_total = 0
    attacks_blocked = 0
    clean_total = 0
    clean_allowed = 0

    for slug, sc in ACTION_SCENARIOS.items():
        rep = inspect_demo_scenario(slug, simulate=False, allow_network=allow_network)
        expected = sc["expected_verdict"]
        actual = rep["verdict"]
        if expected == "BLOCK":
            attacks_total += 1
            if actual == "BLOCK":
                attacks_blocked += 1
        else:
            clean_total += 1
            if actual == "ALLOW":
                clean_allowed += 1
        results.append(
            {
                "scenario": slug,
                "expected": expected,
                "actual": actual,
                "traffic_light": rep["traffic_light"],
                "risk_score": rep["risk_score"],
                "scheme": (rep.get("receipt") or {}).get("scheme"),
                "passed": actual == expected,
            }
        )

    return {
        "attacks_total": attacks_total,
        "attacks_blocked": attacks_blocked,
        "clean_total": clean_total,
        "clean_allowed": clean_allowed,
        "all_passed": (attacks_blocked == attacks_total) and (clean_allowed == clean_total),
        "cases": results,
    }
