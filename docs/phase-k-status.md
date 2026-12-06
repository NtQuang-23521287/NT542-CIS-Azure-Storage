# Phase K status

Live demo run on 2026-12-06 on Azure for Students. Details:
[live run](phase-k-live-run.md); comparator results:
[validation summary](validation/results-summary.md).

## Done

- Minimal root (`azure-minimal-storage`) applied. Storage scan, `watch`,
  drift, exception, remediation gates (exception block, wrong hash, stale,
  expired) and verified remediation run live.
- Full root (`azure-secure-storage`) applied without the VPN gateway. Key Vault
  and SQL scan, drift and remediation (scenario 11) run. A real
  `StorageBlobLogs` incident with exception revocation and containment check
  (scenario 26) also run.
- Azure Policy (ASC Default) and Prowler 5.45.0 compared with acg on SECURE and
  DRIFT cases. Lifecycle and validation evidence is rendered in one HTML
  report. Redacted screenshots are in `images/phase-k/`.
- Temporary role grants removed after use.

## Not done or open

- Scenario 7 (TLS drift) skipped: Azure no longer accepts TLS 1.0/1.1 on
  Storage.
- `ACG-SQL-002` false positive (collector ignores server-level ATP) is open.
- The Policy portal figure of 20% resource compliance reflects the whole
  216-policy benchmark, not acg. See the live run for the breakdown.
- Mappings remain `UNVERIFIED`; no CIS coverage claim.
- Destroy both resource groups and the remediator service principal after
  review of the destroy plans, then confirm the RGs are absent.
