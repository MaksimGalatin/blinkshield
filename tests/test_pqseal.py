# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Постквантовое шифрование: X25519 + ML-KEM-1024 (FIPS 203) → AES-256-GCM. Подмена любого байта — отказ."""
import base64
import json

import pytest

from blinkshield.pqseal import keygen, open_sealed, public_part, seal


def test_roundtrip_and_tamper_and_wrong_key():
    k = keygen()
    env = seal({"x": 1}, public_part(k), b"ctx")
    assert json.loads(open_sealed(env, k)) == {"x": 1} and len(base64.b64decode(env["mlkem_ct"])) == 1568
    for field in ("ct", "mlkem_ct", "eph_x25519"):
        bad = dict(env); b = bytearray(base64.b64decode(bad[field])); b[3] ^= 1; bad[field] = base64.b64encode(bytes(b)).decode()
        with pytest.raises(Exception):
            open_sealed(bad, k)
    with pytest.raises(Exception):
        open_sealed(env, keygen())
