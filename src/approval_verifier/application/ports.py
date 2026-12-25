"""Ports the verifier depends on. Adapters implement them; the application never imports an adapter."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from ..domain.model import Challenge, Grant, RegistrationRequest, RegistryEntry


class Clock(Protocol):
    def now(self) -> datetime: ...


class Store(Protocol):
    """Append-only store. A write that fails raises; nothing is issued without its record (spec §5)."""

    def entries(self) -> list[RegistryEntry]: ...
    def entry(self, entry_id: str) -> RegistryEntry | None: ...
    def entry_by_credential(self, credential_id: bytes) -> RegistryEntry | None: ...
    def append_entry(self, entry: RegistryEntry) -> None: ...
    def sign_count(self, credential_id: bytes) -> int: ...
    def record_sign_count(self, credential_id: bytes, count: int, at: datetime) -> None: ...
    def add_registration(self, request: RegistrationRequest) -> None: ...
    def take_registration(self, registration_id: str, at: datetime) -> RegistrationRequest | None:
        """Return the request and mark it used, or None if it does not exist or was used."""
        ...

    def add_challenge(self, challenge: Challenge) -> None: ...
    def challenge(self, challenge_id: str) -> Challenge | None: ...
    def take_challenge(self, challenge_id: str, at: datetime) -> bool:
        """Mark the challenge used. False if it was used before."""
        ...

    def add_grant(self, grant: Grant) -> None: ...
    def grant(self, grant_id: str) -> Grant | None: ...
    def use_grant(self, grant_id: str, at: datetime, by: str) -> bool:
        """Mark the grant used. False if it was used before."""
        ...

    def grants(self, start: datetime, end: datetime) -> list[Grant]: ...


class GrantSigner(Protocol):
    def sign(self, claims: dict[str, Any]) -> str: ...
    def sign_bytes(self, data: bytes) -> bytes: ...
    def verify_bytes(self, data: bytes, signature: bytes) -> bool: ...
    def jwks(self) -> dict[str, Any]: ...


@dataclass(frozen=True)
class RelyingParty:
    rp_id: str
    rp_name: str
    origins: tuple[str, ...]


@dataclass(frozen=True)
class Lifetimes:
    """AV-Q-01 values; kept as settings until the security architect decides them."""

    challenge_s: int = 120
    grant_s: int = 86_400
    registration_s: int = 300


@dataclass(frozen=True)
class StandIn:
    name: str
    replaces: str
