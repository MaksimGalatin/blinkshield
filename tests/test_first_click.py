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


def test_every_visible_label_is_translated():
    """15.12.2026: часть экранов оставалась английской при испанском, русском и китайском; кнопка файла была на языке браузера."""
    html = (ROOT / "public" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "public" / "i18n.js").read_text(encoding="utf-8")
    keys = set(re.findall(r'data-i18n(?:-html|-ph)?="(\w+)"', html))
    assert len(keys) > 30
    for k in keys:
        assert len(re.findall(rf"\b{k}: ", js)) == 4, k
    assert 'id="qrFile" class="vh"' in html and 'id="qrPickBtn"' in html


def test_short_sign_in_request_for_another_site_is_blocked():
    from blinkshield.extras import inspect_sign_message
    r = inspect_sign_message("jup.ag wants you to sign in with your Solana account", expected_host="jup-ag-claim.xyz")
    assert r["verdict"] == "BLOCK"


def test_bot_marks_english_details_for_other_languages():
    from blinkshield.telegram_bot import answer_for
    rep = {"verdict": "BLOCK", "traffic_light": "RED", "reasons": [{"severity": "critical", "message": "X"}]}
    a = answer_for("https://a.example/x", inspect=lambda *x, **k: rep, lang="ru")
    assert a.splitlines()[:2] == ["🔴 ОПАСНО — не подписывайте", "Подробности на английском:"]
    assert "Подробности" not in answer_for("https://a.example/x", inspect=lambda *x, **k: rep, lang="en")


def test_bot_answers_small_talk_with_help_not_safe():
    from blinkshield.telegram_bot import answer_for
    assert answer_for("hello").startswith("Send me a Blink") and answer_for("привет", lang="ru").startswith("Пришлите")
    assert "SAFE" in answer_for("I agree to the terms of the Example community forum.")
