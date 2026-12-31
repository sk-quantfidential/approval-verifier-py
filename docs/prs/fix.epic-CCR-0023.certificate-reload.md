# fix.epic-CCR-0023.certificate-reload

**Epic:** CCR-0023. Pushed as `claude/project-thread-76a2jr`.

## Summary

- Internal certificates live 24 hours, but the Approval Verifier read its files only at start-up, so it needed a restart at every renewal.
  Now every new connection uses the certificate, key and CA files as they are on disk.
- A CA taken out of the bundle stops being trusted. Open connections keep the certificate they started with.
- Files that cannot be used, for example a new certificate beside the old key, are logged as a warning. The last good ones stay
  in use, and the next connection tries again. At start-up a fault still stops the service.
- DEVELOPMENT without TLS is unchanged.

## Spec

PSAS-TRAD-001 v0.7d §7 *Workload certificate renewal* and its two §13 tests, proposed in trading-system-ecosystem-specs from the
same branch name. Merge that first.

## Order

Contains the commits of this repository's PR 3. Merge those first; this then shows only its own change.

## Testing

The new tests replace the files under a running TLS connection. With the reload switched off, they fail.

## Notes

- `workload_tls.py` is the same file in pricing-oracle-py, portfolio-manager-py, margin-monitor-py, approval-verifier-py and
  crypto-credit-api-py, which share no library.
- It checks the files when a connection opens, so there is no timer or background task.
- uvicorn 0.47 is now the minimum: it added `ssl_context_factory`. The locked version does not change.
- Not changed here, and recorded as gaps in the PSAS: no alarm when a certificate is overdue for renewal; a listed caller can
  resume its session after its certificate expires, until this side next reloads; open connections outlive a certificate; and
  a CA taken out of the bundle stays trusted while the files cannot be used.
- Separately reviewed: nothing blocking. Its findings are fixed or listed here; the fixes were not reviewed again.

## Risk / rollback

No environment uses mTLS yet. Revert to roll back.
