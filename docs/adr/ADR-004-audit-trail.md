# ADR-004 — Authorization Audit Trail

| Field | Value |
|---|---|
| Status | Accepted — failure-handling section superseded by ADR-005 (2026-09-29) |
| Component | kariricode/authorization 4.0 |
| Standards | OWASP ASVS 5.0.0 16.2.1, 16.2.2, 16.3.2, 16.3.3 · ARFA 1.3 P5 |

## Context

ASVS 5.0.0 16.3.2 requires failed authorization attempts to be logged — all decisions at L3 — and 16.3.3 requires logging attempts to bypass security controls. Logging must carry who, what, where and when (16.2.1) with UTC or offset-qualified timestamps (16.2.2).

## Decision

1. `AuthorizationAuditLogger` has two methods: `recordDecision()` and `recordBypass()`. `LayeredAuthorizer` calls exactly one per decision and decides which itself; routing is never inferred from data a policy could forge (the draft's public `isBypass` flag was removed).
2. Sinks: `LoggingBridge` (structured records), `EventDispatcherBridge` (domain events: `AuthorizationDecided`, `AccessGranted`, `AccessDenied`, `AccessBypassed`), fanned out by `CompositeAuthorizationAuditLogger`.
3. Events carry the full `AuthorizationContext` and `AuthorizationResult` — tenant, correlation id and attributes included — instead of a lossy field copy.
4. `AuthorizationContext::$correlationId` replaces the draft's `$requestId` parameter, which the pipeline never passed.
5. ~~Audit failures never abort authorization~~ — superseded by ADR-005: audit failures withhold the decision.

## Consequences

### Positive
- Complete, attributable trail per decision; bypasses are separately alertable (`AccessBypassed`, OWASP Logging Vocabulary `authz_admin`).

### Negative
- Events hold the identity object; subscribers that serialise events must choose what to export.

## References
- OWASP ASVS 5.0.0 V16 Security Logging and Error Handling.
- OWASP Logging Vocabulary Cheat Sheet (`authz_fail`, `authz_admin`).
