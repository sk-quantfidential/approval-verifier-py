from __future__ import annotations

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from approval_verifier.domain.model import (
    ApprovalNotVerified,
    ApproverNotRegistered,
    ChallengeExpired,
    Conflict,
    EntryStatus,
    FourEyesViolation,
    GrantUsed,
    InvalidRequest,
)

from .conftest import World, digest
from .softauthn import UP

D = digest("LT-PROP-0001 material fields")


def _grant(world: World, approver: str = "bob", requester: str = "alice") -> tuple[str, str]:
    challenge, options = world.service.challenge("OP-0507", "LT-PROP-0001", D, requester, approver)
    grant, token = world.service.verify(challenge.challenge_id, world.assertion(approver, options))
    return grant.grant_id, token


def test_registration_is_pending_until_activated(world: World) -> None:
    entry = world.register("alice")
    assert entry.status is EntryStatus.PENDING
    with pytest.raises(ApproverNotRegistered):
        world.service.challenge("OP-0507", "LT-PROP-0001", D, "carol", "alice")


def test_bootstrap_only_while_no_approver_is_active(world: World) -> None:
    world.approver("alice")
    later = world.register("bob")
    with pytest.raises(Conflict):
        world.service.bootstrap(later.entry_id, "kingo")


def test_activation_needs_another_approvers_passkey(world: World) -> None:
    world.approver("alice")
    bob = world.approver("bob")
    assert bob.status is EntryStatus.ACTIVE and bob.activated_by == "alice"
    # The subject cannot activate their own entry.
    carol = world.register("carol")
    with pytest.raises(FourEyesViolation):
        world.service.challenge("APPROVER_ACTIVATION", carol.entry_id, None, "carol", "carol")


def test_grant_is_signed_and_bound_to_the_instruction(world: World) -> None:
    world.approver("alice")
    world.approver("bob")
    grant_id, token = _grant(world)
    key = jwt.PyJWK(world.service.jwks()["keys"][0])
    claims = jwt.decode(token, key.key, algorithms=["EdDSA"], options={"verify_iat": False, "verify_exp": False})
    assert claims["grant_id"] == grant_id
    assert (claims["operation"], claims["instruction_ref"], claims["digest"]) == ("OP-0507", "LT-PROP-0001", D)
    assert (claims["approver"], claims["requester"]) == ("bob", "alice")
    assert claims["expires_at"] - claims["issued_at"] == 86_400


def test_requester_cannot_approve(world: World) -> None:
    world.approver("alice")
    with pytest.raises(FourEyesViolation):
        world.service.challenge("OP-0507", "LT-PROP-0001", D, "alice", "alice")


def test_challenge_is_single_use(world: World) -> None:
    world.approver("alice")
    world.approver("bob")
    challenge, options = world.service.challenge("OP-0507", "LT-PROP-0001", D, "alice", "bob")
    world.service.verify(challenge.challenge_id, world.assertion("bob", options))
    with pytest.raises(ApprovalNotVerified):
        world.service.verify(challenge.challenge_id, world.assertion("bob", options))


def test_challenge_expires(world: World) -> None:
    world.approver("alice")
    world.approver("bob")
    challenge, options = world.service.challenge("OP-0507", "LT-PROP-0001", D, "alice", "bob")
    world.clock.advance(121)
    with pytest.raises(ChallengeExpired):
        world.service.verify(challenge.challenge_id, world.assertion("bob", options))


@pytest.mark.parametrize(
    "tamper",
    [
        {"flags": UP},  # user not verified
        {"origin": "https://evil.example"},
        {"rp_id": "evil.example"},
        {"key": ec.generate_private_key(ec.SECP256R1())},  # wrong key
    ],
)
def test_bad_assertions_are_refused_without_saying_why(world: World, tamper: dict[str, object]) -> None:
    world.approver("alice")
    world.approver("bob")
    challenge, options = world.service.challenge("OP-0507", "LT-PROP-0001", D, "alice", "bob")
    with pytest.raises(ApprovalNotVerified) as err:
        world.service.verify(challenge.challenge_id, world.assertion("bob", options, **tamper))
    assert err.value.message == "The approval could not be verified"


def test_assertion_for_another_digest_is_refused(world: World) -> None:
    world.approver("alice")
    world.approver("bob")
    _, other = world.service.challenge("OP-0507", "LT-PROP-0002", digest("other"), "alice", "bob")
    challenge, _ = world.service.challenge("OP-0507", "LT-PROP-0001", D, "alice", "bob")
    with pytest.raises(ApprovalNotVerified):
        world.service.verify(challenge.challenge_id, world.assertion("bob", other))


def test_another_users_passkey_is_refused(world: World) -> None:
    world.approver("alice")
    world.approver("bob")
    world.approver("carol")
    challenge, options = world.service.challenge("OP-0507", "LT-PROP-0001", D, "alice", "bob")
    with pytest.raises(ApprovalNotVerified):
        world.service.verify(challenge.challenge_id, world.assertion("carol", options))


def test_sign_counter_must_move_forward(world: World) -> None:
    world.approver("alice")
    world.approver("bob")
    _grant(world)
    world.keys["bob"].counter = 0  # a cloned authenticator replays an old counter
    challenge, options = world.service.challenge("OP-0507", "LT-PROP-0001", D, "alice", "bob")
    with pytest.raises(ApprovalNotVerified):
        world.service.verify(challenge.challenge_id, world.assertion("bob", options))


def test_revoked_approver_gets_no_challenge(world: World) -> None:
    world.approver("alice")
    bob = world.approver("bob")
    world.service.revoke(bob.entry_id, "kingo")
    with pytest.raises(ApproverNotRegistered):
        world.service.challenge("OP-0507", "LT-PROP-0001", D, "alice", "bob")


def test_revocation_between_challenge_and_verification(world: World) -> None:
    world.approver("alice")
    bob = world.approver("bob")
    challenge, options = world.service.challenge("OP-0507", "LT-PROP-0001", D, "alice", "bob")
    world.service.revoke(bob.entry_id, "kingo")
    with pytest.raises(ApprovalNotVerified):
        world.service.verify(challenge.challenge_id, world.assertion("bob", options))


def test_grant_is_used_once_and_only_for_its_instruction(world: World) -> None:
    world.approver("alice")
    world.approver("bob")
    grant_id, _ = _grant(world)
    with pytest.raises(ApprovalNotVerified):
        world.service.use_grant(grant_id, "OP-0507", "LT-PROP-0001", digest("changed"), "margin-monitor")
    used = world.service.use_grant(grant_id, "OP-0507", "LT-PROP-0001", D, "margin-monitor")
    assert used.used_by == "margin-monitor"
    with pytest.raises(GrantUsed):
        world.service.use_grant(grant_id, "OP-0507", "LT-PROP-0001", D, "margin-monitor")


def test_expired_grant_is_refused(world: World) -> None:
    world.approver("alice")
    world.approver("bob")
    grant_id, _ = _grant(world)
    world.clock.advance(86_400)
    with pytest.raises(ApprovalNotVerified):
        world.service.use_grant(grant_id, "OP-0507", "LT-PROP-0001", D, "margin-monitor")


def test_reconciliation_lists_issued_and_used(world: World) -> None:
    world.approver("alice")
    world.approver("bob")
    first, _ = _grant(world)
    _grant(world)
    world.service.use_grant(first, "OP-0507", "LT-PROP-0001", D, "margin-monitor")
    start = world.clock.at.replace(hour=0)
    found = world.service.grants(start, start.replace(hour=23))
    assert len(found) == 2 and sum(1 for g in found if g.used_at) == 1


def test_unknown_operation_and_bad_digest_are_refused(world: World) -> None:
    world.approver("alice")
    with pytest.raises(InvalidRequest):
        world.service.challenge("OP-9999", "X", D, "bob", "alice")
    with pytest.raises(InvalidRequest):
        world.service.challenge("OP-0507", "X", "not-a-digest", "bob", "alice")


def test_activator_must_hold_every_operation_of_the_entry(world: World) -> None:
    from approval_verifier.application.ports import Lifetimes, RelyingParty
    from approval_verifier.application.service import VerifierService

    wide = VerifierService(
        world.store,
        world.signer,
        world.clock,
        RelyingParty("localhost", "Crypto Credit", ("http://localhost:3000",)),
        frozenset({"OP-0507", "OP-0903"}),
        Lifetimes(),
    )
    world.service = wide
    world.approver("alice")  # holds OP-0507 only
    entry = world.register("bob", ["OP-0507", "OP-0903"])
    with pytest.raises(ApproverNotRegistered):
        wide.challenge("APPROVER_ACTIVATION", entry.entry_id, None, "bob", "alice")


def test_aaguid_allow_list(world: World) -> None:
    from approval_verifier.application.ports import Lifetimes, RelyingParty
    from approval_verifier.application.service import VerifierService

    strict = VerifierService(
        world.store,
        world.signer,
        world.clock,
        RelyingParty("localhost", "Crypto Credit", ("http://localhost:3000",)),
        frozenset({"OP-0507"}),
        Lifetimes(),
        allowed_aaguids=frozenset({"ee882879-721c-4913-9775-3dfcce97072a"}),
    )
    world.service = strict
    with pytest.raises(ApprovalNotVerified):
        world.register("alice")


def test_registration_is_single_use_and_bound_to_the_user(world: World) -> None:
    from .softauthn import SoftPasskey

    reg_id, options = world.service.registration_options("alice", "alice", ["OP-0507"])
    key = SoftPasskey()
    with pytest.raises(ApprovalNotVerified):
        world.service.register(reg_id, "mallory", key.create(options))
    with pytest.raises(ApprovalNotVerified):
        world.service.register(reg_id, "alice", key.create(options))
