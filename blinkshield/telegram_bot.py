# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Telegram-бот BlinkShield: перешлите ссылку на Blink — получите вердикт до подписи.
Запуск: TELEGRAM_BOT_TOKEN=<токен от @BotFather> python -m blinkshield.telegram_bot
Токен читается только из окружения и никуда не пишется. Бот только читает ссылки и отвечает текстом."""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.request
from typing import Any, Callable

from .link_guard import decode_json_strict, safe_urlopen

URL_RE = re.compile(r"(https?://\S+|solana-action:\S+|solana:\S+)", re.I)
LIGHT = {"RED": "🔴 DANGER — do not sign", "YELLOW": "🟡 CAREFUL — read before signing", "GREEN": "🟢 SAFE — nothing dangerous found"}
L10N = {
    "es": {"det": "Detalles en inglés:", "rcp": "Recibo firmado", "RED": "🔴 PELIGRO — no firmes", "YELLOW": "🟡 CUIDADO — lee antes de firmar", "GREEN": "🟢 SEGURO — nada peligroso",
           "help": "Envíame un enlace Blink o Solana Pay y te diré, antes de firmar, qué hace realmente. También reviso mensajes para firmar y direcciones de billetera.",
           "lose": "Perderías"},
    "ru": {"det": "Подробности на английском:", "rcp": "Подписанная квитанция", "RED": "🔴 ОПАСНО — не подписывайте", "YELLOW": "🟡 ОСТОРОЖНО — прочитайте перед подписью", "GREEN": "🟢 БЕЗОПАСНО — опасного не найдено",
           "help": "Пришлите ссылку Blink или Solana Pay — до подписи скажу, что она делает на самом деле. Проверяю и сообщения на подпись, и адреса кошельков.",
           "lose": "Вы потеряли бы"},
    "zh": {"det": "英文详情：", "rcp": "签名收据", "RED": "🔴 危险 — 不要签名", "YELLOW": "🟡 小心 — 签名前请阅读", "GREEN": "🟢 安全 — 未发现危险",
           "help": "发送 Blink 或 Solana Pay 链接，我会在你签名前告诉你它真正做什么。也可以检查待签名消息和钱包地址。",
           "lose": "你将损失"},
}
WALLET_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")


def _wallet_answer(addr: str, scan=None) -> str:
    if scan is None:
        from .wallet import scan_wallet as scan
    r = scan(addr)
    lines = [f"Wallet {addr[:4]}…{addr[-4:]}: {r['tokens_found']} token account(s)."]
    for a in r.get("approvals") or []:
        lines.append(f"⚠️ {a['delegate'][:6]}… can spend up to {a['amount']:g} of token {str(a['mint'])[:6]}… — revoke: {a['how_to_revoke']}")
    for x in r.get("rows") or []:
        if x["status"] != "OK":
            lines.append(f"• {x['status']} {x.get('symbol') or '?'}: {x['plain_words']}")
    if len(lines) == 1:
        lines.append("🟢 No token approvals and no clones or unpriced tokens among the checked tokens.")
    return "\n".join(lines)[:4000]


def answer_for(text: str, *, inspect: Callable[..., dict[str, Any]] | None = None, inspect_msg: Callable[..., dict[str, Any]] | None = None,
               lang: str = "en", scan=None) -> str:
    """Текст ответа на одно сообщение. Ссылка — проверка Blink; адрес кошелька — его разрешения и токены;
    длинный текст без ссылки — проверка сообщения на подпись."""
    text = (text or "").strip()
    loc = L10N.get((lang or "en")[:2], {})
    if text and WALLET_RE.match(text):
        try:
            return _wallet_answer(text, scan)
        except Exception as exc:
            return f"🟡 Could not read this wallet: {str(exc)[:160]}"
    # короткая реплика («hello») — не сообщение на подпись: подсказка, а не «безопасно»
    chat_only = not URL_RE.search(text) and len(text) < 30 and not re.search(r"sign|wallet|approve|seed|key|claim", text, re.I)
    if not text or text.startswith("/") or chat_only:
        if loc:
            return loc["help"] + "\nhttps://blinkshield.vercel.app"
        return ("Send me a Blink or Solana Pay link and I will tell you, before you sign, what it really does.\n"
                "Paste a message your wallet asks you to sign and I will check it too.\nhttps://blinkshield.vercel.app")
    m = URL_RE.search(text)
    try:
        if m:
            if inspect is None:
                from .inspector import inspect_blink_url as inspect
            rep = inspect(m.group(1).rstrip(").,>"), simulate=True, allow_network=True)
        else:
            if inspect_msg is None:
                from .extras import inspect_sign_message as inspect_msg
            rep = inspect_msg(text)
    except Exception as exc:  # небезопасная ссылка, сеть, разбор — человеку понятная причина
        return f"🔴 I could not check this safely: {str(exc)[:200]}\nDo not sign it until it can be checked."
    lines = [loc.get(rep.get("traffic_light")) or LIGHT.get(rep.get("traffic_light"), rep.get("verdict", "?")), loc.get("det", "")]
    for r in [x for x in rep.get("reasons") or [] if x.get("severity") != "info"][:4] or (rep.get("reasons") or [])[:1]:
        lines.append("• " + str(r.get("message", ""))[:300])
    sm = rep.get("summary_metrics") or {}
    if rep.get("verdict") == "BLOCK" and sm.get("sol_outflow_usd"):
        lines.append(f"\n{loc.get('lose', 'You would lose')} ${float(sm['sol_outflow_usd']):.2f} ({sm.get('sol_outflow')} SOL).")
    sha = (rep.get("receipt") or {}).get("sha256")
    if sha:
        lines.append(f"\n{loc.get('rcp', 'Signed receipt')}: {sha[:16]}…")
    return "\n".join(lines)[:4000]


def _api(token: str, method: str, payload: dict[str, Any], timeout: float = 35) -> dict[str, Any]:
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/{method}", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with safe_urlopen(req, timeout=timeout) as r:
        return decode_json_strict(r.read().decode())


def run(token: str, *, api: Callable[..., dict[str, Any]] = _api, once: bool = False) -> int:
    offset, handled = 0, 0
    while True:
        try:
            upd = api(token, "getUpdates", {"offset": offset, "timeout": 30, "allowed_updates": ["message"]})
        except Exception:
            time.sleep(5)
            continue
        for u in upd.get("result") or []:
            offset = max(offset, int(u["update_id"]) + 1)
            msg = u.get("message") or {}
            chat = (msg.get("chat") or {}).get("id")
            if chat is None:
                continue
            api(token, "sendMessage", {"chat_id": chat, "text": answer_for(msg.get("text") or msg.get("caption") or ""),
                                       "disable_web_page_preview": True})
            handled += 1
        if once:
            return handled


def main() -> int:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        print("Set TELEGRAM_BOT_TOKEN (from @BotFather).", file=sys.stderr)
        return 2
    run(token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
