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

from cryptography.hazmat.primitives import hashes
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


_DEK_CACHE: dict[tuple[str, int], tuple[float, bytes]] = {}
_DEK_TTL = 600.0


def _legacy_dek(tenant_id) -> bytes:
    """v1 ciphertexts used an HKDF-derived key; kept only to read old data."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"dpdp-dek-v1",
                info=str(tenant_id).encode()).derive(settings().master_key)


_ACTIVE_CACHE: dict[str, tuple[float, int]] = {}
_ACTIVE_TTL = 60.0  # how long a replica keeps writing with a key version after another replica rotated it
_keys_pool = None


def _keys_conn():
    """Key lookups use their own small pool. They happen inside request transactions that already hold a connection
    from the main pool; borrowing a second one from that same pool deadlocked once every connection was held by a
    request waiting for its key (found by the end-to-end load test)."""
    global _keys_pool
    from dpdp.core import db
    if _keys_pool is None:
        from psycopg.rows import dict_row
        from psycopg_pool import ConnectionPool
        _keys_pool = ConnectionPool(settings().database_url, min_size=1,
                                    max_size=int(os.environ.get("DPDP_KEYS_POOL_MAX", "4")), open=True,
                                    kwargs={"row_factory": dict_row})
        db.on_close(_close_keys_pool)
    return _keys_pool.connection()


def _close_keys_pool() -> None:
    global _keys_pool
    if _keys_pool is not None:
        _keys_pool.close()
        _keys_pool = None


def _load_dek(tenant_id, version: int | None) -> tuple[int, bytes]:
    """Return (version, plaintext DEK). version=None means the active key, created on first use."""
    import time

    from dpdp.core import kms
    if version is None:  # the active version, cached briefly so each write does not cost a key lookup
        active = _ACTIVE_CACHE.get(str(tenant_id))
        if active and active[0] > time.monotonic():
            hit = _DEK_CACHE.get((str(tenant_id), active[1]))
            if hit and hit[0] > time.monotonic():
                return active[1], hit[1]
    else:
        hit = _DEK_CACHE.get((str(tenant_id), version))
        if hit and hit[0] > time.monotonic():
            return version, hit[1]
    with _keys_conn() as conn:
        q = "SELECT version, wrapped_dek, kek_ref FROM core.tenant_keys WHERE tenant_id=%s AND "
        row = conn.execute(q + ("version=%s" if version is not None else "active ORDER BY version DESC LIMIT 1"),
                           (tenant_id, version) if version is not None else (tenant_id,)).fetchone()
        if row is None:
            if version is not None:
                raise ValueError("unknown key version")
            dek = os.urandom(32)
            wrapped, ref = kms.provider().wrap(dek, str(tenant_id).encode())
            row = conn.execute("""INSERT INTO core.tenant_keys (tenant_id, version, wrapped_dek, kek_ref)
                                  VALUES (%s, 1, %s, %s) ON CONFLICT DO NOTHING RETURNING version, wrapped_dek, kek_ref""",
                               (tenant_id, wrapped, ref)).fetchone()
            conn.commit()
            if row is None:  # another worker created it first
                return _load_dek(tenant_id, None)
    v, wrapped, ref = (row["version"], row["wrapped_dek"], row["kek_ref"]) if isinstance(row, dict) else row
    dek = kms.provider().unwrap(bytes(wrapped), ref, str(tenant_id).encode())
    _DEK_CACHE[(str(tenant_id), v)] = (time.monotonic() + _DEK_TTL, dek)
    if version is None:
        _ACTIVE_CACHE[str(tenant_id)] = (time.monotonic() + _ACTIVE_TTL, v)
    return v, dek


def tenant_dek(tenant_id: uuid.UUID | str) -> bytes:
    return _load_dek(tenant_id, None)[1]


def rotate_dek(tenant_id) -> int:
    """New DEK version for new writes; old versions stay readable."""
    from dpdp.core import kms
    dek = os.urandom(32)
    wrapped, ref = kms.provider().wrap(dek, str(tenant_id).encode())
    with _keys_conn() as conn:
        conn.execute("UPDATE core.tenant_keys SET active=false WHERE tenant_id=%s", (tenant_id,))
        row = conn.execute("""INSERT INTO core.tenant_keys (tenant_id, version, wrapped_dek, kek_ref)
                              SELECT %s, coalesce(max(version),0)+1, %s, %s FROM core.tenant_keys WHERE tenant_id=%s
                              RETURNING version""", (tenant_id, wrapped, ref, tenant_id)).fetchone()
        conn.commit()
    _ACTIVE_CACHE.pop(str(tenant_id), None)
    return row["version"] if isinstance(row, dict) else row[0]


def rewrap_all(tenant_id) -> int:
    """After a KEK rotation in Vault/HSM, re-wrap every DEK under the newest KEK version."""
    from dpdp.core import kms
    n = 0
    with _keys_conn() as conn:
        for r in conn.execute("SELECT version, wrapped_dek, kek_ref FROM core.tenant_keys WHERE tenant_id=%s",
                              (tenant_id,)).fetchall():
            v, w, ref = (r["version"], r["wrapped_dek"], r["kek_ref"]) if isinstance(r, dict) else r
            dek = kms.provider().unwrap(bytes(w), ref, str(tenant_id).encode())
            nw, nref = kms.provider().wrap(dek, str(tenant_id).encode())
            conn.execute("UPDATE core.tenant_keys SET wrapped_dek=%s, kek_ref=%s WHERE tenant_id=%s AND version=%s",
                         (nw, nref, tenant_id, v))
            n += 1
        conn.commit()
    return n


def encrypt(tenant_id: uuid.UUID | str, plaintext: bytes) -> bytes:
    version, dek = _load_dek(tenant_id, None)
    nonce = os.urandom(12)
    return b"\x02" + version.to_bytes(2, "big") + nonce + AESGCM(dek).encrypt(nonce, plaintext, str(tenant_id).encode())


def decrypt(tenant_id: uuid.UUID | str, blob: bytes) -> bytes:
    blob = bytes(blob)
    if blob[:1] == b"\x01":
        return AESGCM(_legacy_dek(tenant_id)).decrypt(blob[1:13], blob[13:], str(tenant_id).encode())
    if blob[:1] != b"\x02":
        raise ValueError("unknown ciphertext version")
    _, dek = _load_dek(tenant_id, int.from_bytes(blob[1:3], "big"))
    return AESGCM(dek).decrypt(blob[3:15], blob[15:], str(tenant_id).encode())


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
def sign(data: bytes) -> bytes:
    from dpdp.core import kms
    return kms.provider().sign(data)


def verify_signature(data: bytes, signature: bytes) -> bool:
    from dpdp.core import kms
    return kms.provider().verify(data, signature)


def public_key_pem() -> str:
    from dpdp.core import kms
    return kms.provider().public_key_pem()


def key_id() -> str:
    from dpdp.core import kms
    return kms.provider().key_id()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sign_compact(payload: dict) -> str:
    """Compact JWS (EdDSA) over the canonical payload, used for consent receipts."""
    header = {"alg": "EdDSA", "kid": key_id(), "typ": "dpdp-receipt+jws"}
    signing_input = f"{b64url(canonical_json(header))}.{b64url(canonical_json(payload))}".encode()
    return f"{signing_input.decode()}.{b64url(sign(signing_input))}"


def verify_compact(token: str) -> dict:
    h, p, s = token.split(".")
    pad = lambda x: x + "=" * (-len(x) % 4)  # noqa: E731
    if not verify_signature(f"{h}.{p}".encode(), base64.urlsafe_b64decode(pad(s))):
        raise ValueError("bad signature")
    return json.loads(base64.urlsafe_b64decode(pad(p)))


def hmac_signature(secret: bytes, timestamp: str, body: bytes) -> str:
    """Webhook signature: hex HMAC-SHA256 over '<timestamp>.<body>'."""
    return hmac.new(bytes(secret), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return sha256(b"")
    level = [sha256(b"\x00" + bytes(leaf)) for leaf in leaves]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]
