# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Дополнительные проверки BlinkShield: подпись сообщения (signMessage), известные адреса мошенников,
сравнение курса Blink с Jupiter и лимит частоты запросов к API."""
from __future__ import annotations

import base64
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .link_guard import decode_json_strict, safe_urlopen

BLOCKLIST_FILE = Path(__file__).resolve().parent / "blocklist.json"
SOL_MINT = "So11111111111111111111111111111111111111112"


# ---------- известные адреса ----------
def load_blocklist() -> dict[str, dict[str, Any]]:
    try:
        rows = decode_json_strict(BLOCKLIST_FILE.read_text(encoding="utf-8")).get("addresses") or []
    except (OSError, ValueError):
        return {}
    return {r["address"]: r for r in rows if isinstance(r, dict) and r.get("address")}


def blocklist_hits(addresses: list[str]) -> list[dict[str, Any]]:
    bl = load_blocklist()
    return [bl[a] for a in dict.fromkeys(addresses) if a in bl]


# ---------- подпись сообщения ----------
_SECRET_ASK = re.compile(r"seed\s*phrase|secret\s*(recovery\s*)?phrase|private\s*key|mnemonic|12\s*words|24\s*words|сид|приватн\w*\s*ключ", re.I)
_MONEY_WORDS = re.compile(r"\b(transfer|withdraw|approve|authori[sz]e|delegate|send all|drain|unlimited)\b", re.I)
_SIWS = re.compile(r"^(?P<domain>[^\s]+) wants you to sign in with your Solana account:?(?:\s+(?P<address>[1-9A-HJ-NP-Za-km-z]{32,44}))?", re.M)


def _field(text: str, name: str) -> str | None:
    m = re.search(rf"^{name}:\s*(.+)$", text, re.M | re.I)
    return m.group(1).strip() if m else None


def _as_bytes(data: str) -> bytes | None:
    s = data.strip()
    if re.fullmatch(r"[A-Za-z0-9+/=\s]{40,}", s):
        try:
            return base64.b64decode(s, validate=False)
        except ValueError:
            return None
    return None


def inspect_sign_message(data: Any, *, expected_host: str = "", wallet_address: str = "") -> dict[str, Any]:
    """Разбор того, что Blink просит подписать как «сообщение». Сообщение не тратит деньги само,
    но им входят на сайты, подтверждают права и иногда подсовывают под видом текста транзакцию."""
    reasons: list[dict[str, str]] = []
    verdict = "ALLOW"

    def bump(level: str) -> None:
        nonlocal verdict
        order = {"ALLOW": 0, "CAUTION": 1, "BLOCK": 2}
        if order[level] > order[verdict]:
            verdict = level

    if isinstance(data, dict):  # SignMessageData из спецификации Actions 2.4
        text = (f"{data.get('domain', '')} wants you to sign in with your Solana account:\n{data.get('address', '')}\n\n"
                f"{data.get('statement', '')}\n\nNonce: {data.get('nonce', '')}\nIssued At: {data.get('issuedAt', '')}"
                + (f"\nChain ID: {data['chainId']}" if data.get("chainId") else ""))
    else:
        text = str(data or "")
    raw = _as_bytes(text)
    if raw is not None:
        try:
            from .solana_tx import decode_solana_transaction
            decode_solana_transaction(base64.b64encode(raw).decode())
            reasons.append({"severity": "critical", "category": "message_is_a_transaction",
                            "message": "The 'message' is really an encoded Solana transaction: signing it can move your funds."})
            bump("BLOCK")
        except Exception:
            printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in raw) / max(1, len(raw))
            if printable < 0.9:
                reasons.append({"severity": "warning", "category": "unreadable_message",
                                "message": "The message is encoded bytes you cannot read: never sign what you cannot read."})
                bump("CAUTION")
            else:
                text = raw.decode("utf-8", "replace")
    if _SECRET_ASK.search(text):
        reasons.append({"severity": "critical", "category": "asks_for_secret",
                        "message": "The message mentions your seed phrase or private key: no real service ever asks for them."})
        bump("BLOCK")
    if _MONEY_WORDS.search(text):
        reasons.append({"severity": "warning", "category": "money_words_in_message",
                        "message": "The message talks about transfers or approvals: a signed message can be used as proof that you agreed."})
        bump("CAUTION")
    try:
        from .sanitizer import scan_action_texts
        sc = scan_action_texts({"message": text}).to_dict()
        if not sc.get("clean", True):
            reasons.append({"severity": "critical", "category": "prompt_injection_in_message",
                            "message": "The message contains instructions aimed at you or your AI assistant."})
            bump("BLOCK")
    except Exception:
        pass
    m = _SIWS.search(text)
    if m:
        dom = m.group("domain").lower().split(":")[0]
        host = (expected_host or "").lower().split(":")[0]
        if host and dom != host and not host.endswith("." + dom):
            reasons.append({"severity": "critical", "category": "sign_in_domain_mismatch",
                            "message": f"The message signs you in to {dom}, but the link came from {host}: a phishing site borrowing another site's login."})
            bump("BLOCK")
        if wallet_address and m.group("address") and m.group("address") != wallet_address:
            reasons.append({"severity": "warning", "category": "sign_in_other_address",
                            "message": "The message names a different wallet address than yours."})
            bump("CAUTION")
        issued = _field(text, "Issued At")
        if issued:
            try:
                age = (datetime.now(timezone.utc) - datetime.fromisoformat(issued.replace("Z", "+00:00"))).total_seconds()
                if age > 600:
                    reasons.append({"severity": "warning", "category": "old_sign_in_message",
                                    "message": f"The sign-in message was created {age / 60:.0f} minutes ago: it may be replayed from another session."})
                    bump("CAUTION")
            except ValueError:
                pass
        if not _field(text, "Nonce"):
            reasons.append({"severity": "warning", "category": "sign_in_without_nonce",
                            "message": "The sign-in message has no nonce, so the same signature can be reused."})
            bump("CAUTION")
    if not reasons:
        reasons.append({"severity": "info", "category": "plain_message",
                        "message": "A readable text message: signing it does not move funds by itself."})
    light = {"ALLOW": "GREEN", "CAUTION": "YELLOW", "BLOCK": "RED"}[verdict]
    return {"schema": "blinkshield.report.v1", "type": "message",
            "inspected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "verdict": verdict, "traffic_light": light,
            "risk_score": {"ALLOW": 5, "CAUTION": 45, "BLOCK": 95}[verdict],
            "reasons": reasons, "message_preview": text[:2000],
            "summary_metrics": {"sol_outflow": 0, "sol_outflow_usd": None, "instruction_count": 0}}


# ---------- курс Blink против Jupiter ----------
def jupiter_compare(pay_sol: float, recv_mint: str, recv_amount: float, decimals: int, *, fetch=None) -> dict[str, Any] | None:
    """Сколько токена Jupiter даёт за те же SOL. Возвращает разницу в процентах (минус — Blink хуже)."""
    if pay_sol <= 0 or not recv_mint or recv_amount is None or decimals is None:
        return None
    from urllib.parse import urlencode
    if fetch is None:
        from .link_guard import safe_fetch_json as fetch
    q = urlencode({"inputMint": SOL_MINT, "outputMint": recv_mint, "amount": int(round(pay_sol * 1e9)), "slippageBps": 50})
    try:
        status, d = fetch("https://lite-api.jup.ag/swap/v1/quote?" + q, timeout_s=8.0)
    except Exception:
        return None
    if status != 200 or not d.get("outAmount"):
        return None
    jup = int(d["outAmount"]) / 10 ** int(decimals)
    if jup <= 0:
        return None
    return {"jupiter_amount": jup, "blink_amount": float(recv_amount), "diff_pct": round((float(recv_amount) - jup) / jup * 100, 1)}


# ---------- лимит частоты ----------
class RateLimiter:
    """Скользящее окно по адресу клиента. Память своя у каждого экземпляра функции — это защита от
    одного зациклившегося клиента, а не от распределённой атаки (её держит платформа)."""

    def __init__(self, per_minute: int = 20) -> None:
        self.per_minute = per_minute
        self.hits: dict[str, list[float]] = {}

    def allow(self, key: str, cost: int = 1, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        q = [t for t in self.hits.get(key, []) if now - t < 60]
        if len(q) + cost > self.per_minute:
            self.hits[key] = q
            return False
        q.extend([now] * cost)
        self.hits[key] = q
        if len(self.hits) > 5000:  # не растим память бесконечно
            for k in list(self.hits)[:2500]:
                self.hits.pop(k, None)
        return True


# ---------- возраст домена ----------
_AGE_CACHE: dict[str, int | None] = {}


def domain_age_days(domain: str, fetch=None) -> int | None:
    """Сколько дней назад зарегистрирован домен (RDAP через rdap.org). Нет ответа — None, ничего не придумываем."""
    if domain in _AGE_CACHE:
        return _AGE_CACHE[domain]
    age = None
    try:
        if fetch is None:
            import urllib.request
            with safe_urlopen(urllib.request.Request(f"https://rdap.org/domain/{domain}", headers={"Accept": "application/rdap+json"}), timeout=8) as r:
                d = decode_json_strict(r.read(262144))
        else:
            d = fetch(domain)
        reg = next((e.get("eventDate") for e in d.get("events") or [] if e.get("eventAction") == "registration"), None)
        if reg:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(reg.replace("Z", "+00:00"))).days
    except Exception:
        age = None
    _AGE_CACHE[domain] = age
    return age


# ---------- понятные имена программ ----------
_JUP: dict[str, str] = {}


def program_labels(ids: list[str], *, allow_network: bool = True) -> dict[str, str]:
    """Имя программы вместо адреса: свои известные + реестр площадок Jupiter (program-id-to-label). Неизвестная — «unknown program»."""
    from .solana_tx import KNOWN_PROGRAM_NAMES
    global _JUP
    if allow_network and not _JUP:
        try:
            from .link_guard import safe_fetch_json
            st, d = safe_fetch_json("https://lite-api.jup.ag/swap/v1/program-id-to-label", timeout_s=8.0)
            if st == 200 and isinstance(d, dict):
                _JUP = {str(k): str(v) for k, v in d.items()}
        except Exception:
            pass
    return {i: KNOWN_PROGRAM_NAMES.get(i) or _JUP.get(i) or "unknown program" for i in dict.fromkeys(ids)}
