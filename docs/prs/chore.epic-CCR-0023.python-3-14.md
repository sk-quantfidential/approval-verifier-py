# chore.epic-CCR-0023.python-3-14

**Epic:** CCR-0023. Pushed as `claude/project-thread-n3t774`.

## Summary

Nothing in the project needs Python 3.13. The minimum is 3.14.11 because earlier 3.14 releases can report one TLS
connection's error on another. A check that provokes the fault hit 60 of 60 healthy connections on 3.14.6 and 0 of
60 on 3.14.11.

- `pyproject.toml` requires Python 3.14.11, and ruff targets 3.14.
- The image moves from `python:3.13-slim` to `python:3.14-slim`. A build on a 3.14 older than 3.14.11 stops with an
  error.
- `.python-version` holds CI and local runs to 3.14, from 3.14.11 up, and CI moves from uv 0.11 to 0.13. Without the
  pin CI would use 3.15, and uv 0.11 does not know 3.14.11.
- `uv.lock` only drops files for older Pythons, and moves to a newer lock format revision. No library version
  changes.
- The caller tests still work around the TLS fault. Only the comment changes, to say which releases have it.

## Testing

On 3.14.11: lint, format, mypy strict and 67 tests pass. The image's install steps were run outside Docker with the
uv version the Dockerfile uses: they work on 3.14.11 and are refused on 3.14.6. The image itself was not built.

## Risk / rollback

Revert to roll back.
