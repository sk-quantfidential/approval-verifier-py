# feature.epic-CCR-0023.approval-verifier

## Summary

The first build of the P21 Approval Verifier (TSE approval verifier service spec v0.1.0, PSAS-TRAD-001 §6, OD-11
passkeys). Screen G approvals can now be signed with a real passkey and checked by a service other than the Margin
Monitor, which is what P21 asks for.

- Approver registry: append-only, each entry version signed with the verifier's key; a forged row is refused.
  Registration makes a pending entry; another active approver activates it with their passkey over the entry digest,
  and must hold every operation the entry would allow. The first entry is activated by the bootstrap ceremony
  (one-time code on stdin, refused once any approver is active). Revocation needs no second approver.
- Challenges: sha256(nonce ‖ instruction digest), single use, 2 minutes, `userVerification: required`, only the
  approver's credentials allowed, requester ≠ approver.
- Verification with py_webauthn: signature, rpId, origin, UP and UV flags, sign counter (synced passkeys that always
  report 0 are accepted, as WebAuthn allows), challenge, registry entry. A challenge is used up by any attempt, and a
  failure never says which check failed.
- Grants: EdDSA compact JWS with the spec's claims plus `iat`/`exp`/`jti`, 24 hours, recorded before they are
  issued, used once and only for the instruction and digest they name. `GET /v1/grants` lists issued and used for
  reconciliation; `GET /v1/keys` serves the JWKS.
- Callers are checked per endpoint group (registration, performing, reconciliation).

## Differences from the spec, for the spec's next version

- Activation reuses `POST /v1/challenges` with `operation: APPROVER_ACTIVATION`; the spec lists no endpoint for the
  activation challenge.
- Revocation is a host command for now; the spec lists no endpoint.
- Grant use takes the operation, instruction reference and digest and checks them.

## Not built yet

- Caller identity from mTLS certificates: until it is, the service refuses to start outside DEVELOPMENT.
- The reconciliation job itself (AV-Q-02); only the listing it needs is here.
- The Margin Monitor and BFF changes that use this service (next PRs).

AV-Q-01 (lifetimes) and AV-Q-04 (accepted authenticators) are settings; AV-Q-03 follows the proposed ceremony.

## Testing

`uv run ruff check src tests && uv run ruff format --check src tests && uv run mypy && uv run pytest -q`: 31 pass.
A software passkey in the tests makes real "none" attestations and ES256 assertions, so verification runs end to
end, including refusals for a missing UV flag, wrong origin, wrong rpId, wrong key, another digest, another user's
passkey, a replayed counter, an expired or reused challenge, and a revoked approver.
