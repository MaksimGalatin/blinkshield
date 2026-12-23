# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Telegram-бот без сети: подставной API и подставная проверка."""
from blinkshield.telegram_bot import answer_for, run


def fake_inspect(url, **kw):
    return {"verdict": "BLOCK", "traffic_light": "RED", "reasons": [{"severity": "critical", "message": "drainer"}],
            "summary_metrics": {"sol_outflow": 1.5, "sol_outflow_usd": 84.8}, "receipt": {"sha256": "ab" * 32}}


def test_answer_for_link_and_message_and_help():
    a = answer_for("look https://x.example/api/actions/a).", inspect=fake_inspect)
    assert a.startswith("🔴") and "drainer" in a and "$84.80" in a and "abababab" in a
    assert "Blink" in answer_for("/start")
    m = answer_for("Please type your seed phrase to verify")
    assert m.startswith("🔴")


def test_run_once_replies_to_each_chat():
    sent = []

    def api(token, method, payload, timeout=35):
        if method == "getUpdates":
            return {"result": [{"update_id": 7, "message": {"chat": {"id": 1}, "text": "/help"}},
                               {"update_id": 8, "message": {"chat": {"id": 2}, "text": "hello there, sign this"}}]}
        sent.append(payload)
        return {"ok": True}

    assert run("T", api=api, once=True) == 2 and {p["chat_id"] for p in sent} == {1, 2}


def test_webhook_secret_and_reply(monkeypatch):
    import json
    from blinkshield import server as S
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    assert S._telegram_webhook(b"{}", "x")[0] == 503
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "T"); monkeypatch.setenv("TELEGRAM_WEBHOOK_SECRET", "s3cret")
    assert S._telegram_webhook(b"{}", "wrong")[0] == 401
    sent = []
    upd = json.dumps({"update_id": 1, "message": {"chat": {"id": 9}, "text": "/start"}}).encode()
    assert S._telegram_webhook(upd, "s3cret", send=sent.append)[0] == 200
    assert json.loads(sent[0])["chat_id"] == 9 and "Blink" in json.loads(sent[0])["text"]
