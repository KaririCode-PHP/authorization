# ADR-005 — Fail-Closed Audit

| Field | Value |
|---|---|
| Status | Accepted — 2026-09-29 (supersedes ADR-004 §5) |
| Component | kariricode/authorization 4.0 |
| Standards | Spec V4.3.3 §8.3 and §29.2 · OWASP ASVS 5.0.0 16.5.3 · OWASP Top 10:2025 A10 · NIST SP 800-53 AU-5 |

## Context

The draft caught any exception from the audit logger, wrote it to `error_log()` and returned the decision anyway. A grant could therefore leave the system with no audit record — a *catch that fails open* on a security path, which Spec V4.3.3 §29.2 forbids and OWASP Top 10:2025 A10 names explicitly. The composite logger also rebuilt each failure as `new RuntimeException($e->getMessage(), $e->getCode())`, which throws `TypeError` for `PDOException` (string SQLSTATE codes) and discarded the original class and stack trace.

## Decision

1. `LayeredAuthorizer` records every decision **before** returning it. Any audit failure raises `AuditFailedException` (7330, contract family `Runtime`, ADR-007) and the decision is withheld — edges map it to HTTP 503 and alert (NIST SP 800-53 AU-5: respond to audit logging process failures).
2. `CompositeAuthorizationAuditLogger` still attempts every sink (a partial record survives a partial outage), then raises one `AuditFailedException` holding all original exceptions in `$failures`; the first is `getPrevious()`.
3. No `error_log()`, no global side channel.
4. Best-effort auditing remains possible, but only as an explicit application choice: a custom sink that catches its own errors and documents it.

## Consequences

### Positive
- No unaudited grant can be returned (ASVS 5.0.0 16.5.3 — no fail-open conditions).
- Failure diagnostics keep the original exception types and traces.
- Verified by the `fail-closed` test group (`composer security`).

### Negative
- Audit-sink outages now reduce availability: authorization fails until the sink recovers. Sinks should be local and fast (buffered logs) with asynchronous shipping.
- A throwing event listener behind `EventDispatcherBridge` also blocks decisions — keep audit listeners separate from best-effort analytics.

## References
- OWASP ASVS 5.0.0 16.5.3; OWASP Top 10:2025 A10 Mishandling of Exceptional Conditions.
- NIST SP 800-53 Rev. 5, AU-5 Response to Audit Logging Process Failures.
