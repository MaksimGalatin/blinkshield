# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Разбор ссылок не падает на странном вводе: только понятный отказ (UnsafeLinkError / ValueError), никаких других исключений."""
import random
import string

from blinkshield.link_guard import UnsafeLinkError, unwrap_blink_url

ALPH = string.printable + "äßЖ中🙂\u200b\u202e\ufeff%#?&=:/@[]"


def test_random_and_nasty_links_never_crash():
    rnd = random.Random(1412)
    nasty = ["", " ", "https://", "solana-action:", "https://dial.to/?action=", "https://dial.to/?action=" + "a" * 5000,
             "https://[::1]/x", "https://user:pass@x.org", "javascript:alert(1)", "file:///etc/passwd", "https://xn--80ak6aa92e.com",
             "solana-action:solana-action:https://x.org", "https://dial.to/?action=solana-action%3Ahttps%253A%252F%252Fx.org"]
    cases = nasty + ["".join(rnd.choice(ALPH) for _ in range(rnd.randint(1, 200))) for _ in range(800)]
    for c in cases:
        try:
            unwrap_blink_url(c)
        except (UnsafeLinkError, ValueError):
            pass
