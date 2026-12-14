# SPDX-License-Identifier: MIT
"""Тесты гибридной постквантовой квитанции Ed25519 + ML-DSA-87 (FIPS 204)."""
from __future__ import annotations

import copy
from pathlib import Path

from blinkshield.proof import corrupt_pq_signature, sign_report, verify_report


def test_hybrid_ed25519_mldsa87_sign_and_verify(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("BLINKSHIELD_KEY_DIR", str(tmp_path))
    report = {"verdict": "ALLOW", "traffic_light": "GREEN", "risk_score": 0, "mint": "So111"}
    report["receipt"] = sign_report(report)

    assert report["receipt"]["scheme"] == "ed25519+ML-DSA-87"
    assert report["receipt"]["pq_alg"] == "ML-DSA-87"

    res = verify_report(report)
    assert res["valid"] is True
    assert res["sha256_ok"] is True
    assert res["ed25519_ok"] is True
    assert res["pq_ok"] is True


def test_rejects_when_only_pq_signature_is_corrupted(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("BLINKSHIELD_KEY_DIR", str(tmp_path))
    report = {"verdict": "BLOCK", "traffic_light": "RED", "risk_score": 90}
    report["receipt"] = sign_report(report)

    tampered = corrupt_pq_signature(report)
    res = verify_report(tampered)
    # Классическая Ed25519 подпись остаётся целой, но ML-DSA-87 бракуется — общая квитанция ОТКЛОНЕНА!
    assert res["sha256_ok"] is True
    assert res["ed25519_ok"] is True
    assert res["pq_ok"] is False
    assert res["valid"] is False


def test_rejects_when_report_body_is_altered(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("BLINKSHIELD_KEY_DIR", str(tmp_path))
    report = {"verdict": "BLOCK", "traffic_light": "RED", "risk_score": 90}
    report["receipt"] = sign_report(report)

    forged = copy.deepcopy(report)
    forged["verdict"] = "ALLOW"
    res = verify_report(forged)
    assert res["valid"] is False
    assert res["sha256_ok"] is False


def test_canonical_payload_survives_js_float_zero_coercion(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("BLINKSHIELD_KEY_DIR", str(tmp_path))
    report = {"verdict": "ALLOW", "pre_sol": 0.0, "post_sol": 10.0, "nested": [{"delta": 0.0}]}
    report["receipt"] = sign_report(report)

    # Имитируем JS JSON.parse / JSON.stringify в браузере, который превращает 0.0 -> 0 и 10.0 -> 10
    js_roundtripped = copy.deepcopy(report)
    js_roundtripped["pre_sol"] = 0
    js_roundtripped["post_sol"] = 10
    js_roundtripped["nested"][0]["delta"] = 0

    res = verify_report(js_roundtripped)
    assert res["sha256_ok"] is True
    assert res["ed25519_ok"] is True
    assert res["pq_ok"] is True
    assert res["valid"] is True

    tampered = corrupt_pq_signature(js_roundtripped)
    res_tampered = verify_report(tampered)
    assert res_tampered["sha256_ok"] is True
    assert res_tampered["ed25519_ok"] is True
    assert res_tampered["pq_ok"] is False
    assert res_tampered["valid"] is False
