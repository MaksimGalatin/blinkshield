# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Гибридная постквантовая квитанция проверки Blink: SHA-256 + Ed25519 + ML-DSA-87 (FIPS 204).

Схема и принцип проверки заимствованы из подхода E:\\CODE\\poisoned-data-firewall\\pdfw\\proof.py
(адаптировано с независимым domain separation `blinkshield-*` и поддержкой serverless-среды без ФС).
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
except Exception:
    _mldsa = None

_IN_MEMORY_SEED: bytes | None = None
# Отпечаток опубликованных ключей (keys/PUBLIC_KEYS.json): sha256(открытый Ed25519 ‖ открытый ML-DSA-87).
# Он лежит в коде, а не берётся из квитанции: ключ внутри квитанции может вписать туда кто угодно.
PUBLISHED_SIGNERS = {"054b40821267f2bbbc280b8d96c3af700ff8aa4b0abbcbb6497e990fa472fd9e": "BlinkShield published key"}


def _get_seed() -> bytes:
    """Загружает 32-байтный секрет подписи из env, локального файла или памяти процесса."""
    global _IN_MEMORY_SEED
    env_hex = (os.environ.get("BLINKSHIELD_SIGNING_SEED_HEX") or "").strip()
    if len(env_hex) >= 64:
        try:
            return bytes.fromhex(env_hex[:64])
        except ValueError:
            pass

    key_dir = Path(os.environ.get("BLINKSHIELD_KEY_DIR", str(Path.home() / ".blinkshield")))
    key_file = key_dir / "signing_seed"
    try:
        key_dir.mkdir(parents=True, exist_ok=True)
        if key_file.exists():
            raw = key_file.read_bytes()
            if len(raw) >= 32:
                return raw[:32]
        seed = secrets.token_bytes(32)
        try:   # права 0600 — в момент создания, а не следом: иначе файл мгновение читают все
            fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:   # второй процесс успел раньше — берём его ключ
            return key_file.read_bytes()[:32]
        with os.fdopen(fd, "wb") as f:
            f.write(seed)
        return seed
    except OSError:
        # В read-only serverless контейнере (например Vercel /var/task) держим seed в памяти инстанса
        if _IN_MEMORY_SEED is None:
            _IN_MEMORY_SEED = hashlib.sha3_256(b"blinkshield-ephemeral|" + secrets.token_bytes(32)).digest()
        return _IN_MEMORY_SEED


def _derive_keys():
    """Выводит независимые ключи Ed25519 и ML-DSA-87 (NIST FIPS 204) из одного seed."""
    seed = _get_seed()
    ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(
        hashlib.sha3_256(b"blinkshield-ed25519-v1|" + seed).digest()
    )
    pq_priv = None
    pq_alg = "none"
    if _mldsa is not None and hasattr(_mldsa, "MLDSA87PrivateKey"):
        pq_priv = _mldsa.MLDSA87PrivateKey.from_seed_bytes(
            hashlib.sha3_256(b"blinkshield-mldsa87-v1|" + seed).digest()
        )
        pq_alg = "ML-DSA-87"
    elif _mldsa is not None and hasattr(_mldsa, "MLDSA65PrivateKey"):
        pq_priv = _mldsa.MLDSA65PrivateKey.from_seed_bytes(
            hashlib.sha3_256(b"blinkshield-mldsa65-v1|" + seed).digest()
        )
        pq_alg = "ML-DSA-65"
    return ed_priv, pq_priv, pq_alg


def _normalize_numbers(val: Any) -> Any:
    """Нормализует целые float (например 0.0 -> 0), чтобы JSON совпадал после браузерного JS JSON.stringify."""
    if isinstance(val, bool):
        return val
    if isinstance(val, float) and val.is_integer():
        return int(val)
    if isinstance(val, dict):
        return {k: _normalize_numbers(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_normalize_numbers(v) for v in val]
    return val


def canonical_payload(body: dict[str, Any]) -> bytes:
    """Каноническая сериализация отчёта BlinkShield без поля receipt для детерминированного хэша."""
    clean = _normalize_numbers({k: v for k, v in body.items() if k != "receipt"})
    return json.dumps(clean, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")


def _pub_bytes(pub_key: Any) -> bytes:
    return pub_key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign_report(body: dict[str, Any]) -> dict[str, str]:
    """Подписывает отчёт BlinkShield одновременно классическим Ed25519 и постквантовым ML-DSA-87."""
    data = canonical_payload(body)
    digest = hashlib.sha256(data).hexdigest()
    ed_priv, pq_priv, pq_alg = _derive_keys()

    receipt: dict[str, str] = {
        "sha256": digest,
        "scheme": f"ed25519+{pq_alg}" if pq_priv is not None else "ed25519",
        "standard": "FIPS 204 (ML-DSA-87) + RFC 8032 (Ed25519)" if pq_priv is not None else "RFC 8032 (Ed25519)",
        "ed25519_public": _pub_bytes(ed_priv.public_key()).hex(),
        "ed25519_signature": ed_priv.sign(data).hex(),
    }
    if pq_priv is not None:
        receipt["pq_alg"] = pq_alg
        receipt["pq_public_b64"] = base64.b64encode(_pub_bytes(pq_priv.public_key())).decode("ascii")
        receipt["pq_signature_b64"] = base64.b64encode(pq_priv.sign(data)).decode("ascii")
    # ровно подписанные байты — браузер читателя проверяет по ним обе подписи сам, без нашего сервера (public/pqverify.js)
    receipt["signed_bytes_b64"] = base64.b64encode(data).decode("ascii")
    return receipt


def fingerprint(receipt: dict[str, Any]) -> str:
    """Отпечаток обеих открытых частей; без постквантовой части он не совпадёт ни с одним доверенным."""
    try:
        return hashlib.sha256(bytes.fromhex(receipt["ed25519_public"]) + base64.b64decode(receipt.get("pq_public_b64") or "")).hexdigest()
    except (KeyError, TypeError, ValueError):
        return ""


def _own_fingerprint() -> str:
    """Отпечаток ключа этого компьютера. Проверка чужой квитанции сама ключ не заводит."""
    key_file = Path(os.environ.get("BLINKSHIELD_KEY_DIR", str(Path.home() / ".blinkshield"))) / "signing_seed"
    if not (os.environ.get("BLINKSHIELD_SIGNING_SEED_HEX") or "").strip() and _IN_MEMORY_SEED is None and not key_file.exists():
        return ""
    ed_priv, pq_priv, _alg = _derive_keys()
    return hashlib.sha256(_pub_bytes(ed_priv.public_key()) + (_pub_bytes(pq_priv.public_key()) if pq_priv is not None else b"")).hexdigest()


def verify_report(body: dict[str, Any], trusted: tuple[str, ...] | list[str] = ()) -> dict[str, Any]:
    """Три ответа, а не один: цел ли отчёт, обе ли подписи на месте, чей это ключ. valid — когда верно всё.

    Раньше подписи проверялись ключами из самой квитанции: подписать подделку своим ключом мог любой, а убрав
    постквантовую часть, получить «верно» по одной классической подписи."""
    res = _verify_signatures(body)
    receipt = body.get("receipt") if isinstance(body.get("receipt"), dict) else {}
    fp = fingerprint(receipt)
    signer = "unknown"
    if fp in PUBLISHED_SIGNERS:
        signer = PUBLISHED_SIGNERS[fp]
    elif fp and fp in {str(t).strip().lower() for t in trusted}:
        signer = "key you named as trusted"
    elif fp and fp == _own_fingerprint():
        signer = "this computer"
    res = {**res, "integrity_ok": bool(res["valid"]), "signer": signer, "signer_trusted": signer != "unknown", "fingerprint": fp}
    if res["valid"] and not res["pq_ok"]:
        res.update(valid=False, reason="Only the classical Ed25519 signature is present; both signatures are required.")
    elif res["valid"] and signer == "unknown":
        res.update(valid=False, reason="Both signatures are correct, but the key is not BlinkShield's and not one you trust: anyone could have signed this.")
    return res


def _verify_signatures(body: dict[str, Any]) -> dict[str, Any]:
    """SHA-256 и подписи ключами из квитанции. Про владельца ключа здесь ничего не известно."""
    receipt = body.get("receipt")
    if not isinstance(receipt, dict):
        return {"valid": False, "sha256_ok": False, "ed25519_ok": False, "pq_ok": False, "reason": "Missing receipt object."}

    data = canonical_payload(body)
    expected_hash = hashlib.sha256(data).hexdigest()
    sha_ok = expected_hash == receipt.get("sha256")
    if not sha_ok:
        return {
            "valid": False,
            "sha256_ok": False,
            "ed25519_ok": False,
            "pq_ok": False,
            "reason": "Payload SHA-256 mismatch (report body was modified after signing).",
        }

    ed_ok = False
    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(receipt["ed25519_public"]))
        pub.verify(bytes.fromhex(receipt["ed25519_signature"]), data)
        ed_ok = True
    except Exception:
        return {
            "valid": False,
            "sha256_ok": True,
            "ed25519_ok": False,
            "pq_ok": False,
            "reason": "Ed25519 classical signature verification failed.",
        }

    pq_alg = receipt.get("pq_alg")
    if pq_alg:
        if _mldsa is None:
            return {
                "valid": False,
                "sha256_ok": True,
                "ed25519_ok": True,
                "pq_ok": False,
                "reason": "Post-quantum ML-DSA support unavailable in this runtime; refusing hybrid receipt.",
            }
        cls_name = {"ML-DSA-87": "MLDSA87PublicKey", "ML-DSA-65": "MLDSA65PublicKey"}.get(pq_alg)
        if not cls_name or not hasattr(_mldsa, cls_name):
            return {
                "valid": False,
                "sha256_ok": True,
                "ed25519_ok": True,
                "pq_ok": False,
                "reason": f"Unsupported post-quantum algorithm '{pq_alg}'.",
            }
        try:
            pq_pub = getattr(_mldsa, cls_name).from_public_bytes(base64.b64decode(receipt["pq_public_b64"]))
            pq_pub.verify(base64.b64decode(receipt["pq_signature_b64"]), data)
        except Exception:
            return {
                "valid": False,
                "sha256_ok": True,
                "ed25519_ok": True,
                "pq_ok": False,
                "reason": f"Post-quantum {pq_alg} signature verification failed (classical Ed25519 passed, PQ failed).",
            }
        return {
            "valid": True,
            "sha256_ok": True,
            "ed25519_ok": True,
            "pq_ok": True,
            "scheme": receipt.get("scheme", f"ed25519+{pq_alg}"),
            "reason": f"Hybrid signature valid: SHA-256 + Ed25519 + {pq_alg} all verified.",
        }

    return {
        "valid": True,
        "sha256_ok": True,
        "ed25519_ok": True,
        "pq_ok": False,
        "scheme": "ed25519",
        "reason": "Ed25519 signature valid (no post-quantum signature attached).",
    }


def corrupt_pq_signature(body: dict[str, Any]) -> dict[str, Any]:
    """Создаёт копию отчёта с повреждением ровно 1 байта ТОЛЬКО в постквантовой подписи ML-DSA для теста."""
    tampered = copy.deepcopy(body)
    receipt = tampered.get("receipt") or {}
    sig_b64 = receipt.get("pq_signature_b64")
    if not sig_b64:
        raise ValueError("The receipt has no post-quantum signature (pq_signature_b64).")
    raw = bytearray(base64.b64decode(sig_b64))
    raw[len(raw) // 2] ^= 0x01
    receipt["pq_signature_b64"] = base64.b64encode(bytes(raw)).decode("ascii")
    tampered["receipt"] = receipt
    return tampered
