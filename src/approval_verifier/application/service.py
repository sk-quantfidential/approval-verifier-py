"""The verifier's use cases: registration, activation, challenges, verification, grant use, reconciliation."""

from __future__ import annotations

import secrets
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import parse_authentication_credential_json
from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidJSONStructure, InvalidRegistrationResponse
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from ..domain.model import (
    ACTIVATION,
    ApprovalNotVerified,
    ApproverNotRegistered,
    Challenge,
    ChallengeExpired,
    Conflict,
    EntryStatus,
    FourEyesViolation,
    Grant,
    GrantUsed,
    InvalidRequest,
    NotFound,
    RegistrationRequest,
    RegistryEntry,
    check_digest,
)
from .ports import Clock, GrantSigner, Lifetimes, RelyingParty, Store

_NOT_VERIFIED = "The approval could not be verified"


class VerifierService:
    def __init__(
        self,
        store: Store,
        signer: GrantSigner,
        clock: Clock,
        rp: RelyingParty,
        operations: frozenset[str],
        lifetimes: Lifetimes,
        allowed_aaguids: frozenset[str] | None = None,
    ) -> None:
        self._store = store
        self._signer = signer
        self._clock = clock
        self._rp = rp
        self._operations = operations
        self._life = lifetimes
        self._aaguids = allowed_aaguids  # AV-Q-04: None accepts any passkey

    # Registration (spec §3) ---------------------------------------------------------------------------------------

    def registration_options(self, user_id: str, user_name: str, operations: list[str]) -> tuple[str, dict[str, Any]]:
        ops = tuple(sorted(set(operations)))
        unknown = [o for o in ops if o not in self._operations]
        if not ops or unknown:
            raise InvalidRequest("Name one or more operations this verifier approves")
        now = self._clock.now()
        existing = [e for e in self._store.entries() if e.user_id == user_id and e.status is not EntryStatus.REVOKED]
        options = generate_registration_options(
            rp_id=self._rp.rp_id,
            rp_name=self._rp.rp_name,
            user_name=user_name,
            user_id=user_id.encode(),
            timeout=self._life.registration_s * 1000,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=e.credential_id) for e in existing],
        )
        request = RegistrationRequest(
            registration_id=f"REG-{uuid.uuid4().hex}",
            user_id=user_id,
            operations=ops,
            challenge=options.challenge,
            expires_at=now + timedelta(seconds=self._life.registration_s),
        )
        self._store.add_registration(request)
        return request.registration_id, _json(options_to_json(options))

    def register(self, registration_id: str, user_id: str, credential: dict[str, Any]) -> RegistryEntry:
        now = self._clock.now()
        request = self._store.take_registration(registration_id, now)
        if request is None or request.user_id != user_id:
            raise ApprovalNotVerified("The registration could not be verified")
        if now >= request.expires_at:
            raise ChallengeExpired("The registration expired; start again")
        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=request.challenge,
                expected_rp_id=self._rp.rp_id,
                expected_origin=list(self._rp.origins),
                require_user_verification=True,
            )
        except (InvalidRegistrationResponse, InvalidJSONStructure, ValueError, KeyError) as exc:
            raise ApprovalNotVerified("The registration could not be verified") from exc
        if self._aaguids is not None and verified.aaguid not in self._aaguids:
            raise ApprovalNotVerified("The registration could not be verified")
        if self._store.entry_by_credential(verified.credential_id) is not None:
            raise Conflict("This passkey is already registered")
        entry = RegistryEntry(
            entry_id=f"APV-{uuid.uuid4().hex[:12]}",
            user_id=user_id,
            credential_id=verified.credential_id,
            public_key=verified.credential_public_key,
            aaguid=verified.aaguid,
            operations=request.operations,
            status=EntryStatus.PENDING,
            recorded_at=now,
        )
        self._store.append_entry(entry)
        self._store.record_sign_count(entry.credential_id, verified.sign_count, now)
        return entry

    def activate(self, entry_id: str, challenge_id: str, assertion: dict[str, Any]) -> RegistryEntry:
        """Activate a pending entry with another approver's passkey (P21 over the entry digest)."""
        entry = self._pending(entry_id)
        challenge = self._store.challenge(challenge_id)
        if challenge is None or challenge.operation != ACTIVATION or challenge.instruction_ref != entry_id:
            raise ApprovalNotVerified(_NOT_VERIFIED)
        if challenge.digest != entry.digest():
            raise ApprovalNotVerified(_NOT_VERIFIED)
        self._verify(challenge, assertion)
        active = replace(
            entry,
            status=EntryStatus.ACTIVE,
            recorded_at=self._clock.now(),
            activated_by=challenge.approver,
            activation_ref=challenge.challenge_id,
        )
        self._store.append_entry(active)
        return active

    def bootstrap(self, entry_id: str, operator: str) -> RegistryEntry:
        """First entry only (OD-13 proposal). The caller checks the one-time code; this checks no entry is active."""
        if any(e.status is EntryStatus.ACTIVE for e in self._store.entries()):
            raise Conflict("Bootstrap is refused once any approver is active")
        entry = self._pending(entry_id)
        now = self._clock.now()
        active = replace(
            entry,
            status=EntryStatus.ACTIVE,
            recorded_at=now,
            activated_by=f"bootstrap:{operator}",
            activation_ref=f"bootstrap@{now.isoformat()}",
        )
        self._store.append_entry(active)
        return active

    def revoke(self, entry_id: str, by: str) -> RegistryEntry:
        """Revocation removes power only, so it needs no second approver and takes effect at once."""
        entry = self._store.entry(entry_id)
        if entry is None:
            raise NotFound("No such registry entry")
        if entry.status is EntryStatus.REVOKED:
            return entry
        revoked = replace(entry, status=EntryStatus.REVOKED, recorded_at=self._clock.now(), revoked_by=by)
        self._store.append_entry(revoked)
        return revoked

    def entries(self) -> list[RegistryEntry]:
        return self._store.entries()

    # Challenge and verification (spec §2) -------------------------------------------------------------------------

    def challenge(
        self, operation: str, instruction_ref: str, digest: str | None, requester: str, approver: str
    ) -> tuple[Challenge, dict[str, Any]]:
        if operation == ACTIVATION:
            entry = self._pending(instruction_ref)
            if entry.user_id != requester:
                raise InvalidRequest("For activation the requester is the entry's subject")
            digest = entry.digest()
            needed: tuple[str, ...] = entry.operations
        elif operation in self._operations:
            if digest is None:
                raise InvalidRequest("A digest of the instruction's material fields is required")
            needed = (operation,)
        else:
            raise InvalidRequest("This verifier does not approve that operation")
        check_digest(digest)
        if not instruction_ref or not requester or not approver:
            raise InvalidRequest("Instruction reference, requester and approver are required")
        if requester == approver:
            raise FourEyesViolation("The approver cannot approve their own request")
        credentials = [e for e in self._store.entries() if e.user_id == approver and _holds(e, needed)]
        if not credentials:
            raise ApproverNotRegistered("The approver has no active passkey for this operation")
        now = self._clock.now()
        challenge = Challenge(
            challenge_id=f"CHL-{uuid.uuid4().hex}",
            operation=operation,
            instruction_ref=instruction_ref,
            digest=digest,
            requester=requester,
            approver=approver,
            nonce=secrets.token_bytes(32),
            created_at=now,
            expires_at=now + timedelta(seconds=self._life.challenge_s),
        )
        self._store.add_challenge(challenge)
        options = generate_authentication_options(
            rp_id=self._rp.rp_id,
            challenge=challenge.webauthn_challenge,
            timeout=self._life.challenge_s * 1000,
            allow_credentials=[PublicKeyCredentialDescriptor(id=e.credential_id) for e in credentials],
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        return challenge, _json(options_to_json(options))

    def verify(self, challenge_id: str, assertion: dict[str, Any]) -> tuple[Grant, str]:
        challenge = self._store.challenge(challenge_id)
        if challenge is None or challenge.operation == ACTIVATION:
            raise ApprovalNotVerified(_NOT_VERIFIED)
        self._verify(challenge, assertion)
        now = self._clock.now()
        grant = Grant(
            grant_id=f"GRT-{uuid.uuid4().hex}",
            operation=challenge.operation,
            instruction_ref=challenge.instruction_ref,
            digest=challenge.digest,
            approver=challenge.approver,
            requester=challenge.requester,
            challenge_id=challenge.challenge_id,
            issued_at=now,
            expires_at=now + timedelta(seconds=self._life.grant_s),
        )
        self._store.add_grant(grant)  # a grant the store cannot record is not issued (spec §5)
        return grant, self._signer.sign(grant.claims())

    def _verify(self, challenge: Challenge, assertion: dict[str, Any]) -> RegistryEntry:
        now = self._clock.now()
        # Take the challenge first: a failed attempt uses it up too, so it cannot be retried or raced.
        if not self._store.take_challenge(challenge.challenge_id, now):
            raise ApprovalNotVerified(_NOT_VERIFIED)
        if now >= challenge.expires_at:
            raise ChallengeExpired("The approval challenge expired; ask for a new one")
        try:
            credential = parse_authentication_credential_json(assertion)
        except (InvalidJSONStructure, InvalidAuthenticationResponse, ValueError, KeyError, TypeError) as exc:
            raise ApprovalNotVerified(_NOT_VERIFIED) from exc
        entry = self._store.entry_by_credential(credential.raw_id)
        needed = self._needed(challenge)
        if entry is None or entry.user_id != challenge.approver or not _holds(entry, needed):
            raise ApprovalNotVerified(_NOT_VERIFIED)
        if entry.user_id == challenge.requester:
            raise FourEyesViolation("The approver cannot approve their own request")
        try:
            verified = verify_authentication_response(
                credential=credential,
                expected_challenge=challenge.webauthn_challenge,
                expected_rp_id=self._rp.rp_id,
                expected_origin=list(self._rp.origins),
                credential_public_key=entry.public_key,
                credential_current_sign_count=self._store.sign_count(entry.credential_id),
                require_user_verification=True,
            )
        except (InvalidAuthenticationResponse, InvalidJSONStructure, ValueError, KeyError) as exc:
            raise ApprovalNotVerified(_NOT_VERIFIED) from exc
        self._store.record_sign_count(entry.credential_id, verified.new_sign_count, now)
        return entry

    def _needed(self, challenge: Challenge) -> tuple[str, ...]:
        if challenge.operation == ACTIVATION:
            entry = self._store.entry(challenge.instruction_ref)
            return entry.operations if entry else (ACTIVATION,)
        return (challenge.operation,)

    def _pending(self, entry_id: str) -> RegistryEntry:
        entry = self._store.entry(entry_id)
        if entry is None:
            raise NotFound("No such registry entry")
        if entry.status is not EntryStatus.PENDING:
            raise Conflict("The registry entry is not pending")
        return entry

    # Grant use and reconciliation ---------------------------------------------------------------------------------

    def use_grant(self, grant_id: str, operation: str, instruction_ref: str, digest: str, caller: str) -> Grant:
        grant = self._store.grant(grant_id)
        if grant is None:
            raise NotFound("No such grant")
        if (grant.operation, grant.instruction_ref, grant.digest) != (operation, instruction_ref, digest):
            raise ApprovalNotVerified("The grant is not for this instruction")
        now = self._clock.now()
        if grant.used_at is not None:
            raise GrantUsed("The grant was used already")
        if now >= grant.expires_at:
            raise ApprovalNotVerified("The grant expired; a fresh approval is needed")
        if not self._store.use_grant(grant_id, now, caller):
            raise GrantUsed("The grant was used already")
        return replace(grant, used_at=now, used_by=caller)

    def grants(self, start: datetime, end: datetime) -> list[Grant]:
        if end <= start:
            raise InvalidRequest("The period end must be after its start")
        return self._store.grants(start.astimezone(UTC), end.astimezone(UTC))

    def jwks(self) -> dict[str, Any]:
        return self._signer.jwks()


def _holds(entry: RegistryEntry, operations: tuple[str, ...]) -> bool:
    """An approver may approve only what they hold; to activate an entry they must hold all of its operations."""
    return entry.status is EntryStatus.ACTIVE and all(op in entry.operations for op in operations)


def _json(text: str) -> dict[str, Any]:
    import json

    value: dict[str, Any] = json.loads(text)
    return value
