"""Envelope encryption, hashing and signing helpers.

* Per-tenant data keys are derived from the master key (KEK) with HKDF. In production the
  KEK lives in Vault transit or a PKCS#11 HSM; swap `_kek()` for a KMS client.
* AES-256-GCM for field encryption, with the tenant id as associated data so a ciphertext
  copied to another tenant fails to decrypt.
* Ed25519 for signing receipts and audit checkpoints.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import uuid
from datetime import date, datetime
from decimal import Decimal
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from dpdp.config import settings


def _json_default(o: Any) -> Any:
    if isinstance(o, (datetime, date)):
        return o.isoformat()
    if isinstance(o, (uuid.UUID, Decimal)):
        return str(o)
    if isinstance(o, (bytes, bytearray, memoryview)):
        return bytes(o).hex()
    raise TypeError(f"not serialisable: {type(o)}")


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON used for every hash in the platform."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=_json_default).encode()


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def chain_hash(prev_hash: bytes | None, record: dict) -> bytes:
    return sha256((prev_hash or b"\x00" * 32) + canonical_json(record))


def _kek() -> bytes:
    return settings().master_key


def tenant_dek(tenant_id: uuid.UUID | str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"dpdp-dek-v1",
                info=str(tenant_id).encode()).derive(_kek())


def encrypt(tenant_id: uuid.UUID | str, plaintext: bytes) -> bytes:
    nonce = os.urandom(12)
    return b"\x01" + nonce + AESGCM(tenant_dek(tenant_id)).encrypt(nonce, plaintext, str(tenant_id).encode())


def decrypt(tenant_id: uuid.UUID | str, blob: bytes) -> bytes:
    blob = bytes(blob)
    if blob[:1] != b"\x01":
        raise ValueError("unknown ciphertext version")
    return AESGCM(tenant_dek(tenant_id)).decrypt(blob[1:13], blob[13:], str(tenant_id).encode())


def encrypt_json(tenant_id, obj: Any) -> bytes:
    return encrypt(tenant_id, canonical_json(obj))


def decrypt_json(tenant_id, blob: bytes) -> Any:
    return json.loads(decrypt(tenant_id, blob))


def lookup_hash(tenant_hmac_key: bytes, value: str) -> bytes:
    return hmac.new(bytes(tenant_hmac_key), value.strip().encode(), hashlib.sha256).digest()


def new_token(prefix: str) -> str:
    return f"{prefix}_{secrets.token_urlsafe(18)}"


def hash_api_key(key: str) -> bytes:
    return sha256(key.encode())


# ----------------------------------------------------------------- signing
def _signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(settings().signing_seed)


def sign(data: bytes) -> bytes:
    return _signing_key().sign(data)


def public_key_pem() -> str:
    return _signing_key().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sign_compact(payload: dict) -> str:
    """Compact JWS (EdDSA) over the canonical payload, used for consent receipts."""
    header = {"alg": "EdDSA", "kid": settings().signing_key_id, "typ": "dpdp-receipt+jws"}
    signing_input = f"{b64url(canonical_json(header))}.{b64url(canonical_json(payload))}".encode()
    return f"{signing_input.decode()}.{b64url(sign(signing_input))}"


def verify_compact(token: str) -> dict:
    h, p, s = token.split(".")
    pad = lambda x: x + "=" * (-len(x) % 4)  # noqa: E731
    _signing_key().public_key().verify(base64.urlsafe_b64decode(pad(s)), f"{h}.{p}".encode())
    return json.loads(base64.urlsafe_b64decode(pad(p)))


def hmac_signature(secret: bytes, timestamp: str, body: bytes) -> str:
    """Webhook signature: hex HMAC-SHA256 over '<timestamp>.<body>'."""
    return hmac.new(bytes(secret), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return sha256(b"")
    level = [sha256(b"\x00" + bytes(l)) for l in leaves]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]
