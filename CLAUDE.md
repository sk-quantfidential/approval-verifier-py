# approval-verifier-py — Claude instructions

P21 Approval Verifier. Python 3.14.11+, uv, FastAPI, py_webauthn, ruff, mypy strict, pytest. Repo epic code: APV.
Programme work uses the plan's epic (for example `epic-CCR-0023`).

## Rules

- Specs live in trading-system-ecosystem-specs; change the spec first, then the code.
- The verifier never receives an instruction, only its digest, and never performs an operation.
- Requester ≠ approver, always. User verification is always required. Challenges and grants are single use.
- Registry, uses and grants are append-only; every registry entry version is signed, and an unsigned one is refused.
- Nothing is issued that the store has not recorded. A failed check never says which check failed.
- The grant-signing key comes from the secret store. No secrets in code or config files; settings from `AV_*`.
- Development stand-ins are refused outside DEVELOPMENT; outside DEVELOPMENT serve only over mTLS.

## Checks

```bash
uv run ruff check src tests && uv run ruff format --check src tests && uv run mypy && uv run pytest -q
```

## Git

- Branch `<type>.epic-<CODE>-<NNNN>.<milestone>`; PR doc at `docs/prs/<branch>.md`; squash merge to `main`.
- Commits: `<type>(epic-<CODE>-<NNNN>): why, not what`.
