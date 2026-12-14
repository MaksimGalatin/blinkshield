# SPDX-License-Identifier: MIT
"""В репозитории только публичные ключи прод-подписи (сид — в переменной Vercel)."""
import json
from pathlib import Path


def test_published_public_keys_are_well_formed():
    k = json.loads((Path(__file__).resolve().parents[1] / "keys" / "PUBLIC_KEYS.json").read_text(encoding="utf-8"))
    assert set(k) == {"scheme", "ed25519_public", "pq_alg", "pq_public_b64"}
    assert len(bytes.fromhex(k["ed25519_public"])) == 32 and k["pq_alg"] == "ML-DSA-87"
