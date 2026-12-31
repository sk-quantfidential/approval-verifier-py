# fix.epic-CCR-0023.expired-callers

**Epic:** CCR-0023. Pushed as `claude/project-thread-76a2jr`.

## Summary

- A listed caller could go on connecting after its certificate expired, by resuming its TLS session: TLS checks the expiry only
  in a full handshake. Each resumed connection renewed the session, so there was no fixed limit.
- Now the Approval Verifier reads the expiry on every connection, resumed or not, and refuses an expired caller before a request is read.
- An open connection is closed when the caller's certificate expires. Otherwise a caller could simply keep one open. A request or
  price stream in progress at that moment is cut; the caller reconnects with its renewed certificate.
- Both are logged as a warning. DEVELOPMENT without TLS is unchanged.

## Spec

PSAS-TRAD-001 v0.7f §7 *Workload certificate renewal* and its §13 test, in trading-system-ecosystem-specs from the same branch name.
Merge that first.

## Testing

A real TLS server, with the service's clock moved past the certificate's expiry while the TLS library still accepts the caller.
Covered: a resumed session, a request on an open connection, and a stream in progress. Without the check, the tests fail.

## Notes

- The same change is in pricing-oracle-py, portfolio-manager-py, margin-monitor-py and approval-verifier-py.
- A caller renews at half its certificate's life, so in normal running only a connection open for some 12 hours is cut.
- The expiry is checked when a connection opens, before each piece of a request is read, and at least once a minute, so a
  changed clock or a busy service does not let a late request in.
- Separately reviewed: nothing blocking. Its findings are fixed; the fixes were not reviewed again.
- Still recorded as gaps in the PSAS: no alarm when a renewal is overdue, no deny-list for revoked certificates, and a CA taken
  out of the bundle stays trusted while the files cannot be used.

## Risk / rollback

No environment uses mTLS yet. Revert to roll back.
