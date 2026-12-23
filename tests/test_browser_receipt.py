# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Квитанция несёт ровно подписанные байты: по ним браузер читателя проверяет обе подписи без нашего сервера."""
import base64
import hashlib

from blinkshield.proof import canonical_payload, sign_report, verify_report


def test_receipt_carries_the_exact_signed_bytes():
    body = {"verdict": "BLOCK", "risk_score": 100, "summary_metrics": {"sol_outflow": 1.5, "sol_outflow_usd": 85.25}}
    body["receipt"] = sign_report(body)
    raw = base64.b64decode(body["receipt"]["signed_bytes_b64"])
    assert raw == canonical_payload(body)
    assert hashlib.sha256(raw).hexdigest() == body["receipt"]["sha256"]
    assert verify_report(body)["valid"]
