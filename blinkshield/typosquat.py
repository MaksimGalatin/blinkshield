# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Домены, похожие на известные проекты Solana: jup-ag.com вместо jup.ag, raydiurn.io вместо raydium.io.
Самая частая фишинговая ссылка в описании токена или в Blink. Общий модуль PDFW и BlinkShield."""
from __future__ import annotations

import unicodedata
import urllib.parse

KNOWN = ("jup.ag", "raydium.io", "orca.so", "phantom.app", "phantom.com", "solflare.com", "pump.fun", "meteora.ag", "tiplink.io",
         "dial.to", "solana.com", "coingecko.com", "geckoterminal.com", "magiceden.io", "tensor.trade", "marinade.finance",
         "jito.network", "drift.trade", "kamino.finance", "backpack.app", "squads.so", "dexscreener.com", "birdeye.so", "bonkcoin.com")
BAIT = ("airdrop", "claim", "bonus", "reward", "gift", "free", "verify", "connect", "wallet", "drop", "mint")
CONFUSABLE = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a", "$": "s", "-": "", "_": ""})


def _registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _skeleton(s: str) -> str:
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().lower()
    return s.replace("rn", "m").replace("vv", "w").translate(CONFUSABLE)


def _lev(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike(url: str) -> dict[str, str] | None:
    """Если ссылка ведёт на домен, похожий на известный, но не на него самого, — вернуть оба."""
    try:
        host = (urllib.parse.urlparse(url if "://" in url else "https://" + url).hostname or "").lower()
    except ValueError:
        return None
    if not host:
        return None
    reg = _registrable(host)
    if reg in KNOWN or any(host == k or host.endswith("." + k) for k in KNOWN):
        return None
    name = reg.rsplit(".", 1)[0]
    sk = _skeleton(name)
    bait = any(w in name for w in BAIT)
    for k in KNOWN:
        kn = k.rsplit(".", 1)[0]
        ks, full = _skeleton(kn), _skeleton(k.replace(".", ""))
        if sk in (ks, full) or (len(ks) >= 4 and _lev(sk, ks) <= 1) or (len(full) >= 5 and _lev(sk, full) <= 1):
            return {"domain": reg, "looks_like": k}
        # имя известного проекта плюс слово-приманка: pumpfun-airdrop, jupiter-claim; «solanabeach» без приманки не трогаем
        if bait and ((len(full) >= 5 and full in sk) or (len(ks) >= 4 and ks in sk)):
            return {"domain": reg, "looks_like": k}
        if host.startswith(kn + ".") and reg != k:   # jup.ag.claim-airdrop.xyz
            return {"domain": host, "looks_like": k}
    return None
