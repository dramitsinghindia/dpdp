"""Key management providers.

The platform never holds a long-term key in its own memory or database in production:

* `env`   (dev / small installs): KEK from DPDP_MASTER_KEY, Ed25519 signing seed from DPDP_SIGNING_SEED.
* `vault` (recommended): HashiCorp Vault transit engine. DEKs are wrapped/unwrapped with
          transit/encrypt and transit/decrypt; receipts and checkpoints are signed with transit/sign
          using an ed25519 key. Vault itself can be sealed by an HSM (PKCS#11 seal).
* `pkcs11`: direct HSM use via python-pkcs11 (AES key-wrap + EdDSA/ECDSA). Loaded only when selected.

Select with DPDP_KMS_PROVIDER. Vault settings: VAULT_ADDR, VAULT_TOKEN (or a token file mounted by
Vault Agent at VAULT_TOKEN_FILE), DPDP_VAULT_KEK_KEY, DPDP_VAULT_SIGNING_KEY, VAULT_CACERT.
"""
from __future__ import annotations

import base64
import json
import os
import ssl
from typing import Protocol

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class KeyProvider(Protocol):
    name: str

    def wrap(self, dek: bytes, context: bytes) -> tuple[bytes, str]: ...
    def unwrap(self, wrapped: bytes, kek_ref: str, context: bytes) -> bytes: ...
    def sign(self, data: bytes) -> bytes: ...
    def verify(self, data: bytes, signature: bytes) -> bool: ...
    def public_key_pem(self) -> str: ...
    def key_id(self) -> str: ...


class EnvProvider:
    name = "env"

    def __init__(self, master_key: bytes, signing_seed: bytes, key_id: str):
        self._kek, self._sk, self._kid = master_key, Ed25519PrivateKey.from_private_bytes(signing_seed), key_id

    def wrap(self, dek: bytes, context: bytes) -> tuple[bytes, str]:
        nonce = os.urandom(12)
        return nonce + AESGCM(self._kek).encrypt(nonce, dek, context), "env:v1"

    def unwrap(self, wrapped: bytes, kek_ref: str, context: bytes) -> bytes:
        wrapped = bytes(wrapped)
        return AESGCM(self._kek).decrypt(wrapped[:12], wrapped[12:], context)

    def sign(self, data: bytes) -> bytes:
        return self._sk.sign(data)

    def verify(self, data: bytes, signature: bytes) -> bool:
        try:
            self._sk.public_key().verify(signature, data)
            return True
        except Exception:  # noqa: BLE001
            return False

    def public_key_pem(self) -> str:
        return self._sk.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def key_id(self) -> str:
        return self._kid


class VaultTransitProvider:
    name = "vault"

    def __init__(self, addr: str, kek_key: str, signing_key: str, mount: str = "transit", token: str | None = None,
                 token_file: str | None = None, cacert: str | None = None, http=None):
        self.addr, self.kek, self.sk, self.mount = addr.rstrip("/"), kek_key, signing_key, mount
        self._token, self._token_file = token, token_file
        self._ctx = ssl.create_default_context(cafile=cacert) if cacert else None
        self._http = http or self._urllib
        self._pk_cache: tuple | None = None

    def _token_value(self) -> str:
        if self._token_file and os.path.exists(self._token_file):
            return open(self._token_file).read().strip()  # Vault Agent rotates this file
        if not self._token:
            raise RuntimeError("VAULT_TOKEN or VAULT_TOKEN_FILE required")
        return self._token

    def _urllib(self, method: str, path: str, body: dict | None) -> dict:
        from dpdp.core import net
        with net.request(f"{self.addr}/v1/{path}", method=method,
                         data=json.dumps(body).encode() if body is not None else None,
                         headers={"X-Vault-Token": self._token_value(), "Content-Type": "application/json"},
                         timeout=5, context=self._ctx) as r:
            return json.loads(r.read() or b"{}")

    @staticmethod
    def _b64(b: bytes) -> str:
        return base64.b64encode(b).decode()

    def wrap(self, dek: bytes, context: bytes) -> tuple[bytes, str]:
        r = self._http("POST", f"{self.mount}/encrypt/{self.kek}", {"plaintext": self._b64(dek)})
        ct = r["data"]["ciphertext"]                    # 'vault:v3:...'
        version = ct.split(":")[1]
        return ct.encode(), f"vault:{self.mount}/{self.kek}:{version}"

    def unwrap(self, wrapped: bytes, kek_ref: str, context: bytes) -> bytes:
        r = self._http("POST", f"{self.mount}/decrypt/{self.kek}", {"ciphertext": bytes(wrapped).decode()})
        return base64.b64decode(r["data"]["plaintext"])

    def sign(self, data: bytes) -> bytes:
        r = self._http("POST", f"{self.mount}/sign/{self.sk}", {"input": self._b64(data)})
        return base64.b64decode(r["data"]["signature"].split(":")[-1])

    def verify(self, data: bytes, signature: bytes) -> bool:
        # Try every key version, so signatures made before a signing-key rotation still verify.
        for raw in self._public_keys()[1].values():
            try:
                Ed25519PublicKey.from_public_bytes(raw).verify(signature, data)
                return True
            except Exception:  # noqa: BLE001, S112
                continue
        return False

    def _public_keys(self) -> tuple[int, dict[int, bytes]]:
        """(latest version, {version: raw public key}), cached for five minutes."""
        import time
        if self._pk_cache is None or time.monotonic() - self._pk_cache[0] > 300:
            r = self._http("GET", f"{self.mount}/keys/{self.sk}", None)
            keys = {int(v): base64.b64decode(k["public_key"]) for v, k in r["data"]["keys"].items()}
            self._pk_cache = (time.monotonic(), int(r["data"]["latest_version"]), keys)
        return self._pk_cache[1], self._pk_cache[2]

    def _raw_public(self) -> bytes:
        latest, keys = self._public_keys()
        return keys[latest]

    def public_key_pem(self) -> str:
        return Ed25519PublicKey.from_public_bytes(self._raw_public()).public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def key_id(self) -> str:
        return f"vault:{self.mount}/{self.sk}:v{self._public_keys()[0]}"


class Pkcs11Provider:  # pragma: no cover - requires an HSM or SoftHSM
    """HSM via PKCS#11 (e.g. Thales Luna, Utimaco, SoftHSM2 for testing). AES key-wrap for DEKs
    and EdDSA for signatures. Requires `pip install python-pkcs11`."""
    name = "pkcs11"

    def __init__(self, lib: str, token_label: str, pin: str, kek_label: str, signing_label: str):
        import pkcs11  # type: ignore
        self._pkcs11 = pkcs11
        self._lib = pkcs11.lib(lib)
        self._token = self._lib.get_token(token_label=token_label)
        self._pin, self._kek_label, self._sk_label = pin, kek_label, signing_label

    def _session(self):
        return self._token.open(user_pin=self._pin)

    def wrap(self, dek: bytes, context: bytes) -> tuple[bytes, str]:
        p = self._pkcs11
        with self._session() as s:
            kek = s.get_key(label=self._kek_label, key_type=p.KeyType.AES)
            iv = os.urandom(12)
            ct = kek.encrypt(dek, mechanism=p.Mechanism.AES_GCM, mechanism_param=(iv, context, 128))
            return iv + ct, f"pkcs11:{self._kek_label}"

    def unwrap(self, wrapped: bytes, kek_ref: str, context: bytes) -> bytes:
        p = self._pkcs11
        wrapped = bytes(wrapped)
        with self._session() as s:
            kek = s.get_key(label=self._kek_label, key_type=p.KeyType.AES)
            return kek.decrypt(wrapped[12:], mechanism=p.Mechanism.AES_GCM, mechanism_param=(wrapped[:12], context, 128))

    def sign(self, data: bytes) -> bytes:
        p = self._pkcs11
        with self._session() as s:
            key = s.get_key(label=self._sk_label, object_class=p.ObjectClass.PRIVATE_KEY)
            return key.sign(data, mechanism=p.Mechanism.EDDSA)

    def verify(self, data: bytes, signature: bytes) -> bool:
        p = self._pkcs11
        with self._session() as s:
            key = s.get_key(label=self._sk_label, object_class=p.ObjectClass.PUBLIC_KEY)
            return key.verify(data, signature, mechanism=p.Mechanism.EDDSA)

    def public_key_pem(self) -> str:
        return "(held in HSM; export with your HSM tooling)"

    def key_id(self) -> str:
        return f"pkcs11:{self._sk_label}"


_provider: KeyProvider | None = None


def provider() -> KeyProvider:
    global _provider
    if _provider is None:
        from dpdp.config import settings
        s = settings()
        kind = os.environ.get("DPDP_KMS_PROVIDER", "env")
        if kind == "vault":
            _provider = VaultTransitProvider(os.environ["VAULT_ADDR"], os.environ.get("DPDP_VAULT_KEK_KEY", "dpdp-kek"),
                                             os.environ.get("DPDP_VAULT_SIGNING_KEY", "dpdp-signing"),
                                             mount=os.environ.get("DPDP_VAULT_TRANSIT_MOUNT", "transit"),
                                             token=os.environ.get("VAULT_TOKEN"),
                                             token_file=os.environ.get("VAULT_TOKEN_FILE"),
                                             cacert=os.environ.get("VAULT_CACERT"))
        elif kind == "pkcs11":
            _provider = Pkcs11Provider(os.environ["PKCS11_LIB"], os.environ["PKCS11_TOKEN"], os.environ["PKCS11_PIN"],
                                       os.environ.get("PKCS11_KEK_LABEL", "dpdp-kek"),
                                       os.environ.get("PKCS11_SIGNING_LABEL", "dpdp-signing"))
        else:
            _provider = EnvProvider(s.master_key, s.signing_seed, s.signing_key_id)
    return _provider


def set_provider(p: KeyProvider | None) -> None:
    """For tests and for embedding."""
    global _provider
    _provider = p
