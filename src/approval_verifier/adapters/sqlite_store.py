"""SQLite store. Append-only: registry entries, sign counts, uses and grants are only ever inserted.

Each registry entry version is signed by the verifier; an entry whose signature does not check is refused, so a
change made to the database outside the service cannot add or widen an approver.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from ..application.ports import GrantSigner
from ..domain.model import Challenge, EntryStatus, Grant, RegistrationRequest, RegistryEntry

_TABLES = {
    "registry": "seq INTEGER PRIMARY KEY AUTOINCREMENT, entry_id TEXT NOT NULL, credential_id TEXT NOT NULL, "
    "body TEXT NOT NULL, signature BLOB NOT NULL",
    "sign_counts": "seq INTEGER PRIMARY KEY AUTOINCREMENT, credential_id TEXT NOT NULL, count INTEGER NOT NULL, "
    "at TEXT NOT NULL",
    "registrations": "registration_id TEXT PRIMARY KEY, body TEXT NOT NULL",
    "registration_uses": "registration_id TEXT PRIMARY KEY, at TEXT NOT NULL",
    "challenges": "challenge_id TEXT PRIMARY KEY, body TEXT NOT NULL",
    "challenge_uses": "challenge_id TEXT PRIMARY KEY, at TEXT NOT NULL",
    "grants": "grant_id TEXT PRIMARY KEY, issued_at TEXT NOT NULL, body TEXT NOT NULL",
    "grant_uses": "grant_id TEXT PRIMARY KEY, at TEXT NOT NULL, by TEXT NOT NULL",
}


def _schema() -> str:
    parts = []
    for name, cols in _TABLES.items():
        parts.append(f"CREATE TABLE IF NOT EXISTS {name} ({cols});")
        for verb in ("UPDATE", "DELETE"):
            parts.append(
                f"CREATE TRIGGER IF NOT EXISTS {name}_no_{verb.lower()} BEFORE {verb} ON {name} "
                f"BEGIN SELECT RAISE(ABORT, '{name} is append-only'); END;"
            )
    parts.append("CREATE INDEX IF NOT EXISTS registry_entry ON registry (entry_id, seq);")
    parts.append("CREATE INDEX IF NOT EXISTS registry_credential ON registry (credential_id, seq);")
    parts.append("CREATE INDEX IF NOT EXISTS sign_counts_credential ON sign_counts (credential_id, seq);")
    return "\n".join(parts)


class StoreTampered(RuntimeError):
    """A registry entry's signature does not check. Nothing is approved on it."""


class SqliteStore:
    def __init__(self, path: Path | str, signer: GrantSigner) -> None:
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._lock = threading.Lock()
        self._signer = signer
        self._db.executescript(_schema())

    # Registry ---------------------------------------------------------------------------------------------------

    def _entry(self, row: tuple[str, bytes]) -> RegistryEntry:
        body, signature = row
        if not self._signer.verify_bytes(body.encode(), signature):
            raise StoreTampered("A registry entry's signature does not check")
        return _entry_from(json.loads(body))

    def entries(self) -> list[RegistryEntry]:
        with self._lock:
            rows = self._db.execute(
                "SELECT body, signature FROM registry WHERE seq IN (SELECT MAX(seq) FROM registry GROUP BY entry_id) "
                "ORDER BY seq"
            ).fetchall()
        return [self._entry(r) for r in rows]

    def entry(self, entry_id: str) -> RegistryEntry | None:
        with self._lock:
            row = self._db.execute(
                "SELECT body, signature FROM registry WHERE entry_id = ? ORDER BY seq DESC LIMIT 1", (entry_id,)
            ).fetchone()
        return self._entry(row) if row else None

    def entry_by_credential(self, credential_id: bytes) -> RegistryEntry | None:
        with self._lock:
            row = self._db.execute(
                "SELECT body, signature FROM registry WHERE credential_id = ? ORDER BY seq DESC LIMIT 1",
                (credential_id.hex(),),
            ).fetchone()
        return self._entry(row) if row else None

    def append_entry(self, entry: RegistryEntry) -> None:
        body = json.dumps(_entry_to(entry), sort_keys=True, separators=(",", ":"))
        signature = self._signer.sign_bytes(body.encode())
        with self._lock:
            self._db.execute(
                "INSERT INTO registry (entry_id, credential_id, body, signature) VALUES (?, ?, ?, ?)",
                (entry.entry_id, entry.credential_id.hex(), body, signature),
            )

    def sign_count(self, credential_id: bytes) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT count FROM sign_counts WHERE credential_id = ? ORDER BY seq DESC LIMIT 1",
                (credential_id.hex(),),
            ).fetchone()
        return int(row[0]) if row else 0

    def record_sign_count(self, credential_id: bytes, count: int, at: datetime) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO sign_counts (credential_id, count, at) VALUES (?, ?, ?)",
                (credential_id.hex(), count, at.isoformat()),
            )

    # Single-use records -----------------------------------------------------------------------------------------

    def _take(self, table: str, key: str, value: str, at: datetime) -> bool:
        try:
            with self._lock:
                self._db.execute(f"INSERT INTO {table} ({key}, at) VALUES (?, ?)", (value, at.isoformat()))  # noqa: S608
        except sqlite3.IntegrityError:
            return False
        return True

    def add_registration(self, request: RegistrationRequest) -> None:
        body = {
            "user_id": request.user_id,
            "operations": list(request.operations),
            "challenge": request.challenge.hex(),
            "expires_at": request.expires_at.isoformat(),
        }
        with self._lock:
            self._db.execute(
                "INSERT INTO registrations (registration_id, body) VALUES (?, ?)",
                (request.registration_id, json.dumps(body)),
            )

    def take_registration(self, registration_id: str, at: datetime) -> RegistrationRequest | None:
        with self._lock:
            row = self._db.execute(
                "SELECT body FROM registrations WHERE registration_id = ?", (registration_id,)
            ).fetchone()
        if row is None or not self._take("registration_uses", "registration_id", registration_id, at):
            return None
        b = json.loads(row[0])
        return RegistrationRequest(
            registration_id,
            b["user_id"],
            tuple(b["operations"]),
            bytes.fromhex(b["challenge"]),
            datetime.fromisoformat(b["expires_at"]),
        )

    def add_challenge(self, challenge: Challenge) -> None:
        body = {
            "operation": challenge.operation,
            "instruction_ref": challenge.instruction_ref,
            "digest": challenge.digest,
            "requester": challenge.requester,
            "approver": challenge.approver,
            "nonce": challenge.nonce.hex(),
            "created_at": challenge.created_at.isoformat(),
            "expires_at": challenge.expires_at.isoformat(),
        }
        with self._lock:
            self._db.execute(
                "INSERT INTO challenges (challenge_id, body) VALUES (?, ?)", (challenge.challenge_id, json.dumps(body))
            )

    def challenge(self, challenge_id: str) -> Challenge | None:
        with self._lock:
            row = self._db.execute("SELECT body FROM challenges WHERE challenge_id = ?", (challenge_id,)).fetchone()
        if row is None:
            return None
        b = json.loads(row[0])
        return Challenge(
            challenge_id,
            b["operation"],
            b["instruction_ref"],
            b["digest"],
            b["requester"],
            b["approver"],
            bytes.fromhex(b["nonce"]),
            datetime.fromisoformat(b["created_at"]),
            datetime.fromisoformat(b["expires_at"]),
        )

    def take_challenge(self, challenge_id: str, at: datetime) -> bool:
        return self._take("challenge_uses", "challenge_id", challenge_id, at)

    # Grants -----------------------------------------------------------------------------------------------------

    def add_grant(self, grant: Grant) -> None:
        body = {
            "operation": grant.operation,
            "instruction_ref": grant.instruction_ref,
            "digest": grant.digest,
            "approver": grant.approver,
            "requester": grant.requester,
            "challenge_id": grant.challenge_id,
            "expires_at": grant.expires_at.isoformat(),
        }
        with self._lock:
            self._db.execute(
                "INSERT INTO grants (grant_id, issued_at, body) VALUES (?, ?, ?)",
                (grant.grant_id, grant.issued_at.isoformat(), json.dumps(body)),
            )

    def _grant_rows(self, where: str, args: tuple[Any, ...]) -> list[Grant]:
        with self._lock:
            rows = self._db.execute(
                "SELECT g.grant_id, g.issued_at, g.body, u.at, u.by FROM grants g "  # noqa: S608
                f"LEFT JOIN grant_uses u ON u.grant_id = g.grant_id WHERE {where} ORDER BY g.issued_at",
                args,
            ).fetchall()
        grants = []
        for grant_id, issued_at, body, used_at, used_by in rows:
            b = json.loads(body)
            grants.append(
                Grant(
                    grant_id,
                    b["operation"],
                    b["instruction_ref"],
                    b["digest"],
                    b["approver"],
                    b["requester"],
                    b["challenge_id"],
                    datetime.fromisoformat(issued_at),
                    datetime.fromisoformat(b["expires_at"]),
                    datetime.fromisoformat(used_at) if used_at else None,
                    used_by,
                )
            )
        return grants

    def grant(self, grant_id: str) -> Grant | None:
        found = self._grant_rows("g.grant_id = ?", (grant_id,))
        return found[0] if found else None

    def use_grant(self, grant_id: str, at: datetime, by: str) -> bool:
        try:
            with self._lock:
                self._db.execute(
                    "INSERT INTO grant_uses (grant_id, at, by) VALUES (?, ?, ?)", (grant_id, at.isoformat(), by)
                )
        except sqlite3.IntegrityError:
            return False
        return True

    def grants(self, start: datetime, end: datetime) -> list[Grant]:
        # Times are stored as UTC ISO strings, so they compare in order as text.
        return self._grant_rows("g.issued_at >= ? AND g.issued_at < ?", (start.isoformat(), end.isoformat()))


def _entry_to(e: RegistryEntry) -> dict[str, Any]:
    return {
        "entry_id": e.entry_id,
        "user_id": e.user_id,
        "credential_id": e.credential_id.hex(),
        "public_key": e.public_key.hex(),
        "aaguid": e.aaguid,
        "operations": list(e.operations),
        "status": e.status.value,
        "recorded_at": e.recorded_at.isoformat(),
        "activated_by": e.activated_by,
        "activation_ref": e.activation_ref,
        "revoked_by": e.revoked_by,
    }


def _entry_from(b: dict[str, Any]) -> RegistryEntry:
    return RegistryEntry(
        entry_id=b["entry_id"],
        user_id=b["user_id"],
        credential_id=bytes.fromhex(b["credential_id"]),
        public_key=bytes.fromhex(b["public_key"]),
        aaguid=b["aaguid"],
        operations=tuple(b["operations"]),
        status=EntryStatus(b["status"]),
        recorded_at=datetime.fromisoformat(b["recorded_at"]),
        activated_by=b["activated_by"],
        activation_ref=b["activation_ref"],
        revoked_by=b["revoked_by"],
    )
