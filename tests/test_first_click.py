# -*- coding: utf-8 -*-
"""Первое нажатие судьи: ссылка по умолчанию должна быть публичной, а сообщения об отказе — понятными (английский)."""
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_default_link_is_public():
    html = (ROOT / "public" / "index.html").read_text(encoding="utf-8")
    assert 'value="https://blinkshield.vercel.app/api/actions/drainer-airdrop"' in html and "blinkshield.local" not in html


def test_user_errors_are_english():
    for f in ("link_guard.py", "inspector.py", "solana_tx.py", "proof.py"):
        for line in (ROOT / "blinkshield" / f).read_text(encoding="utf-8").splitlines():
            if re.search(r"raise \w+\(", line):
                assert not re.search("[А-Яа-я]", line.split("#")[0]), line


def test_verdict_texts_in_four_languages():
    js = (ROOT / "public" / "i18n.js").read_text(encoding="utf-8")
    for key in ("subAllow", "subCaution", "subBlock", "tipSite"):
        assert js.count(key + ":") == 4, key
