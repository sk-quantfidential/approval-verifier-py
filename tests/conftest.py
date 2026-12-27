from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from approval_verifier.adapters.signer import Ed25519Signer
from approval_verifier.adapters.sqlite_store import SqliteStore
from approval_verifier.application.ports import Lifetimes, RelyingParty
from approval_verifier.application.service import VerifierService
from approval_verifier.domain.model import ACTIVATION, RegistryEntry

from .softauthn import SoftPasskey


@dataclass
class FixedClock:
    at: datetime = field(default_factory=lambda: datetime(2026, 12, 25, 9, 0, tzinfo=UTC))

    def now(self) -> datetime:
        return self.at

    def advance(self, seconds: float) -> None:
        self.at += timedelta(seconds=seconds)


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


@dataclass
class World:
    service: VerifierService
    store: SqliteStore
    signer: Ed25519Signer
    clock: FixedClock
    keys: dict[str, SoftPasskey] = field(default_factory=dict)

    def register(self, user: str, operations: list[str] | None = None) -> RegistryEntry:
        reg_id, options = self.service.registration_options(user, f"{user}@example.test", operations or ["OP-0507"])
        key = SoftPasskey()
        self.keys[user] = key
        return self.service.register(reg_id, user, key.create(options))

    def approver(self, user: str) -> RegistryEntry:
        """Registered and active: the first by bootstrap, later ones activated by an existing approver."""
        entry = self.register(user)
        active = [e for e in self.store.entries() if e.status.value == "ACTIVE"]
        if not active:
            return self.service.bootstrap(entry.entry_id, "kingo")
        activator = active[0].user_id
        challenge, options = self.service.challenge(ACTIVATION, entry.entry_id, None, user, activator)
        return self.service.activate(entry.entry_id, challenge.challenge_id, self.keys[activator].get(options))

    def assertion(self, user: str, options: dict[str, Any], **kw: Any) -> dict[str, Any]:
        return self.keys[user].get(options, **kw)


@pytest.fixture
def world() -> World:
    signer = Ed25519Signer.ephemeral()
    store = SqliteStore(":memory:", signer)
    clock = FixedClock()
    service = VerifierService(
        store,
        signer,
        clock,
        RelyingParty("localhost", "Crypto Credit", ("http://localhost:3000",)),
        frozenset({"OP-0507"}),
        Lifetimes(),
    )
    return World(service, store, signer, clock)
