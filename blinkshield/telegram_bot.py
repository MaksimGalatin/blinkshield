# SPDX-License-Identifier: MIT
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

URL_RE = re.compile(r"(https?://\S+|solana-action:\S+|solana:\S+)", re.I)
LIGHT = {"RED": "🔴 DANGER — do not sign", "YELLOW": "🟡 CAREFUL — read before signing", "GREEN": "🟢 SAFE — nothing dangerous found"}


def answer_for(text: str, *, inspect: Callable[..., dict[str, Any]] | None = None, inspect_msg: Callable[..., dict[str, Any]] | None = None) -> str:
    """Текст ответа на одно сообщение. Ссылка — проверка Blink; длинный текст без ссылки — проверка сообщения на подпись."""
    text = (text or "").strip()
    if not text or text.startswith("/start") or text.startswith("/help"):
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
    lines = [LIGHT.get(rep.get("traffic_light"), rep.get("verdict", "?")), ""]
    for r in [x for x in rep.get("reasons") or [] if x.get("severity") != "info"][:4] or (rep.get("reasons") or [])[:1]:
        lines.append("• " + str(r.get("message", ""))[:300])
    sm = rep.get("summary_metrics") or {}
    if rep.get("verdict") == "BLOCK" and sm.get("sol_outflow_usd"):
        lines.append(f"\nYou would lose ${float(sm['sol_outflow_usd']):.2f} ({sm.get('sol_outflow')} SOL).")
    sha = (rep.get("receipt") or {}).get("sha256")
    if sha:
        lines.append(f"\nSigned receipt: {sha[:16]}…")
    return "\n".join(lines)[:4000]


def _api(token: str, method: str, payload: dict[str, Any], timeout: float = 35) -> dict[str, Any]:
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/{method}", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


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
