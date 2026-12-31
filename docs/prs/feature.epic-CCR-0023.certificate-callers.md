# feature.epic-CCR-0023.certificate-callers

**Epic:** CCR-0023. Pushed as `claude/project-thread-yxjh7e`.

## Summary

- The Approval Verifier now reads its caller from the mTLS certificate, so it can start outside DEVELOPMENT. Before, it
  knew callers only by a Development header and refused to start anywhere else.
- The caller is the certificate's one URI name, `spiffe://<trust domain>/<workload id>`. No such name, more than one, an
  unlisted one or one from another deployment is refused: the connection is closed before a request is read, and the
  refusal is logged. This covers every route, health checks included.
- Each caller then reaches only its own endpoints. The Margin Monitor may ask only about OP-0507.
- The caller lists are now fixed in code. `AV_REGISTRATION_CALLERS`, `AV_PERFORMING_CALLERS` and
  `AV_RECONCILIATION_CALLERS` are gone, because PSAS §7 says no setting widens the list.
- `GET /v1/keys` is for performing services only, as the service spec says. It was open to anyone.
- `AV_TRUST_DOMAIN` is new and required wherever a client CA is set, so always outside DEVELOPMENT.
- Half an mTLS setup, or mTLS together with the Development header, is refused in every environment.
- DEVELOPMENT with the header is otherwise unchanged.

## Spec

PSAS-TRAD-001 §7 (AR-01, *Service callers*) and the §13 tests *Caller name* and *Unlisted service caller*, proposed in
[TSE PR 46](https://github.com/sk-quantfidential/trading-system-ecosystem-specs/pull/46). Merge that first.
Endpoints per caller: approval verifier service spec §4.

## Testing

The new tests run a real TLS server with certificates from a throwaway CA, and the real app behind it: every endpoint is
tried by every caller, with a header that names the right caller each time. ruff and mypy are clean.

## Notes

- The connection check is the module used in pricing-oracle-py, portfolio-manager-py and margin-monitor-py. Here it also
  passes the workload id to the app, because this service has several callers with different rights.
- It extends uvicorn's `H11Protocol`, because uvicorn does not pass the client certificate to the app. `uv.lock` pins the
  version, and the TLS tests fail if an upgrade breaks it.
- `POST /v1/verifications` names a challenge, not an operation. With one performing service that is enough. When the
  Portfolio Manager is added, a challenge must also be tied to the service that asked for it.
- Not changed here: the BFF still refuses an Approval Verifier address outside DEVELOPMENT, so passkeys cannot be
  registered there until that is lifted.

## Risk / rollback

No environment uses mTLS yet. Whoever issues the certificates must put the URI name in them. Revert to roll back.
