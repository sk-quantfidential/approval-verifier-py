"""Registry entries, challenges and grants. Pure data and rules, no I/O."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum

ACTIVATION = "APPROVER_ACTIVATION"  # the operation of activating a pending registry entry (spec §3)
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


class VerifierError(Exception):
    """A refusal with a common.v1.ErrorResponse error class. Messages never say which check failed."""

    status = 400
    error = "INVALID_REQUEST"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class ApproverNotRegistered(VerifierError):
    status, error = 403, "APPROVER_NOT_REGISTERED"


class ApprovalNotVerified(VerifierError):
    status, error = 403, "APPROVAL_NOT_VERIFIED"


class ChallengeExpired(VerifierError):
    status, error = 403, "CHALLENGE_EXPIRED"


class GrantUsed(VerifierError):
    status, error = 409, "GRANT_USED"


class FourEyesViolation(VerifierError):
    status, error = 403, "FOUR_EYES_VIOLATION"


class NotFound(VerifierError):
    status, error = 404, "NOT_FOUND"


class Conflict(VerifierError):
    status, error = 409, "CONFLICT"


class InvalidRequest(VerifierError):
    pass


def check_digest(digest: str) -> str:
    if not _DIGEST.fullmatch(digest):
        raise InvalidRequest("The digest is the lower-case hex sha256 of the instruction's material fields")
    return digest


class EntryStatus(StrEnum):
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"


@dataclass(frozen=True)
class RegistryEntry:
    """One approver credential. Each change is a new signed version of the entry (append-only)."""

    entry_id: str
    user_id: str
    credential_id: bytes
    public_key: bytes
    aaguid: str
    operations: tuple[str, ...]
    status: EntryStatus
    recorded_at: datetime
    activated_by: str | None = None  # user id of the activating approver, or "bootstrap:<operator>"
    activation_ref: str | None = None  # challenge id, or the bootstrap record
    revoked_by: str | None = None

    def digest(self) -> str:
        """Digest of what activation approves: who, which credential, which operations (spec §3)."""
        body = {
            "entry_id": self.entry_id,
            "user_id": self.user_id,
            "credential_id": self.credential_id.hex(),
            "public_key": self.public_key.hex(),
            "aaguid": self.aaguid,
            "operations": sorted(self.operations),
        }
        return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def allows(self, operation: str) -> bool:
        return self.status is EntryStatus.ACTIVE and operation in self.operations


@dataclass(frozen=True)
class RegistrationRequest:
    """A WebAuthn creation ceremony in progress: single use, short-lived."""

    registration_id: str
    user_id: str
    operations: tuple[str, ...]
    challenge: bytes
    expires_at: datetime


@dataclass(frozen=True)
class Challenge:
    """A WebAuthn request challenge bound to one instruction (spec §2 step 2)."""

    challenge_id: str
    operation: str
    instruction_ref: str
    digest: str
    requester: str
    approver: str
    nonce: bytes
    created_at: datetime
    expires_at: datetime

    @property
    def webauthn_challenge(self) -> bytes:
        """challenge = sha256(nonce ‖ digest), so the signed assertion covers the instruction digest."""
        return hashlib.sha256(self.nonce + bytes.fromhex(self.digest)).digest()


@dataclass(frozen=True)
class Grant:
    grant_id: str
    operation: str
    instruction_ref: str
    digest: str
    approver: str
    requester: str
    challenge_id: str
    issued_at: datetime
    expires_at: datetime
    used_at: datetime | None = None
    used_by: str | None = None

    def claims(self) -> dict[str, object]:
        return {
            "grant_id": self.grant_id,
            "operation": self.operation,
            "instruction_ref": self.instruction_ref,
            "digest": self.digest,
            "approver": self.approver,
            "requester": self.requester,
            "issued_at": int(self.issued_at.timestamp()),
            "expires_at": int(self.expires_at.timestamp()),
            # Registered claims as well, so standard JWT libraries enforce expiry.
            "iat": int(self.issued_at.timestamp()),
            "exp": int(self.expires_at.timestamp()),
            "jti": self.grant_id,
        }


@dataclass(frozen=True)
class GrantPeriod:
    grants: list[Grant] = field(default_factory=list)
