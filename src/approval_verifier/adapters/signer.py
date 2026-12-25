"""Ed25519 grant signer (key class TOK-SIG). The private key comes from the secret store and never leaves here."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path
from typing import Any

import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..application.ports import StandIn

EPHEMERAL_KEY_STAND_IN = StandIn(
    "Ephemeral grant-signing key", "Grant-signing key from the secret store (TOK-SIG); grants die with the process"
)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Ed25519Signer:
    def __init__(self, key: Ed25519PrivateKey) -> None:
        self._key = key
        raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self._public_raw = raw
        # RFC 7638 thumbprint as the key id.
        thumb = f'{{"crv":"Ed25519","kty":"OKP","x":"{_b64(raw)}"}}'.encode()
        self.kid = _b64(hashlib.sha256(thumb).digest())

    @classmethod
    def from_pem_file(cls, path: Path) -> Ed25519Signer:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("The grant-signing key must be an Ed25519 private key")
        return cls(key)

    @classmethod
    def ephemeral(cls) -> Ed25519Signer:
        return cls(Ed25519PrivateKey.generate())

    def sign(self, claims: dict[str, Any]) -> str:
        return jwt.encode(claims, self._key, algorithm="EdDSA", headers={"kid": self.kid, "typ": "p21-grant+jwt"})

    def sign_bytes(self, data: bytes) -> bytes:
        return self._key.sign(data)

    def verify_bytes(self, data: bytes, signature: bytes) -> bool:
        try:
            self._key.public_key().verify(signature, data)
        except InvalidSignature:
            return False
        return True

    def jwks(self) -> dict[str, Any]:
        jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64(self._public_raw), "kid": self.kid, "alg": "EdDSA"}
        return {"keys": [{**jwk, "use": "sig"}]}
