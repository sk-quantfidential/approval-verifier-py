# approval-verifier-py

P21 Approval Verifier for the crypto credit system. It checks every approval of a high-consequence operation without
trusting the service that performs it (PSAS-TRAD-001 §6, SEC-PAT-001 P21):

- the **approver registry**: who may approve which operation, with their passkey; append-only, every entry version
  signed by the verifier, so a row written to the database from outside cannot add or widen an approver;
- **challenges** bound to one instruction: WebAuthn challenge = sha256(nonce ‖ digest of the material fields),
  single use, user verification required;
- **verification** of the passkey assertion (signature, rpId, origin, user present and verified, sign counter,
  challenge, registry entry, requester ≠ approver);
- **grants**: compact JWS (EdDSA), single use, checked and used by the performing service;
- **reconciliation**: grants issued and used in a period.

Spec: TSE `specs/services/crypto-credit/approval_verifier_service_spec.md` v0.1.0 (Proposed). First user: Screen G
limit changes, OP-0507, in margin-monitor-py.

## Endpoints

| Endpoint | Caller group |
|----------|--------------|
| `POST /v1/registrations/options`, `POST /v1/registrations` | registration (the BFF) |
| `POST /v1/challenges` with `operation: APPROVER_ACTIVATION`, `POST /v1/registrations/{id}/activate` | registration |
| `POST /v1/challenges`, `POST /v1/verifications`, `POST /v1/grants/{id}/use` | performing services |
| `GET /v1/grants?from=&to=` | reconciliation |
| `GET /v1/keys` | performing services (public keys, JWKS) |

Activation reuses `/v1/challenges`: the verifier computes the entry digest itself, the requester is the entry's
subject, and the activating approver must hold every operation the entry would allow.

## Callers

Over mTLS a caller must be on the PSAS §7 list of service callers: its certificate names it in one URI,
`spiffe://<AV_TRUST_DOMAIN>/<workload id>`. Any other connection is closed before a request is read, health checks
included. A refused certificate from our CA is logged; one from another CA, or none, fails in the TLS handshake and is
not. A listed caller reaches only its own endpoints:

| Workload id | May call |
|-------------|----------|
| `crypto-credit-bff` | Registration and activation |
| `margin-monitor` | Challenges, verifications, grant use and public keys, for OP-0507 only |
| `reconciliation` | Grants issued and used |

Renewed certificate, key and CA files are used from the next connection on, with no restart (PSAS §7 *Workload certificate
renewal*, `workload_tls.py`). Files that cannot be used are logged as a warning, and the last good ones stay in use.

A caller whose certificate has expired is refused, even when it resumes a session, and its open connections are closed.

The list is in `presentation/callers.py`; no setting widens it.

## Host ceremonies

```bash
# OD-13 (Proposed): activate the first approver. The code is read from stdin, never an argument.
echo "$CODE" | uv run approval-verifier bootstrap APV-… --operator kingo
uv run approval-verifier revoke APV-… --operator kingo   # removes power at once, no second approver
uv run approval-verifier entries
```

## Stand-ins (reported at `GET /health`)

| Stand-in | Behaviour |
|----------|-----------|
| Ephemeral grant-signing key | DEVELOPMENT without `AV_GRANT_SIGNING_KEY_PATH`: a key per process, so grants and the registry's signatures do not outlive a restart |
| Caller from `X-Dev-Caller` | DEVELOPMENT only, and refused together with mTLS. Otherwise the caller comes from its certificate |

## Settings (`AV_*`)

`AV_ENVIRONMENT`, `AV_DB_PATH`, `AV_RP_ID`, `AV_ORIGINS`, `AV_OPERATIONS`, `AV_CHALLENGE_TTL_S` (120),
`AV_GRANT_TTL_S` (86400), `AV_ALLOWED_AAGUIDS` (unset = any passkey), `AV_GRANT_SIGNING_KEY_PATH`,
`AV_BOOTSTRAP_CODE`, `AV_TLS_CERT_PATH`, `AV_TLS_KEY_PATH`, `AV_CLIENT_CA_PATH`, `AV_TRUST_DOMAIN`,
`AV_DEV_TRUST_HEADERS`. The AV-Q-01 and AV-Q-04 values
stay settings until the security architect decides them. Outside DEVELOPMENT: mTLS, a key from the secret store,
https origins, and no stand-ins.

## Run

```bash
AV_DEV_TRUST_HEADERS=true uv run approval-verifier serve
```

## Checks

```bash
uv run ruff check src tests && uv run ruff format --check src tests && uv run mypy && uv run pytest -q
```
