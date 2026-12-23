# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""В репозитории только публичные ключи прод-подписи (сид — в переменной Vercel)."""
import json
from pathlib import Path


def test_published_public_keys_are_well_formed():
    k = json.loads((Path(__file__).resolve().parents[1] / "keys" / "PUBLIC_KEYS.json").read_text(encoding="utf-8"))
    assert set(k) == {"scheme", "ed25519_public", "pq_alg", "pq_public_b64"}
    assert len(bytes.fromhex(k["ed25519_public"])) == 32 and k["pq_alg"] == "ML-DSA-87"


def test_code_pins_exactly_the_published_key():
    import base64
    import hashlib
    from blinkshield.proof import PUBLISHED_SIGNERS
    k = json.loads((Path(__file__).resolve().parents[1] / "keys" / "PUBLIC_KEYS.json").read_text(encoding="utf-8"))
    assert list(PUBLISHED_SIGNERS) == [hashlib.sha256(bytes.fromhex(k["ed25519_public"]) + base64.b64decode(k["pq_public_b64"])).hexdigest()]
