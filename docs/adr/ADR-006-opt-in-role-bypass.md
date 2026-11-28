# ADR-006 — Opt-In Role Bypass

| Field | Value |
|---|---|
| Status | Accepted — 2026-09-29 |
| Component | kariricode/authorization 4.0 |
| Standards | Spec V4.3.3 §8.3 (fail closed) · OWASP ASVS 5.0.0 8.4.1, 8.4.2, 16.3.3 |

## Context

The draft enabled a superadmin bypass by default for any identity holding a role literally named `superadmin`. Role names are data: in multi-tenant RBAC, tenant administrators commonly create and assign roles. Whoever can create a role with that name could skip every policy, including cross-tenant guards (ASVS 5.0.0 8.4.1). Market practice is opt-in: Laravel's `Gate::before()` and Symfony's role hierarchy both require explicit configuration.

## Decision

1. `AuthorizerConfiguration::$bypassRole` defaults to `null` — **bypass disabled**. An empty string is rejected at construction.
2. When configured, the bypass is evaluated before any policy, audited through `recordBypass()` and published as `AccessBypassed` for alerting (ASVS 16.3.3; OWASP Logging Vocabulary `authz_admin`).
3. The bypass checks the literal role on the identity — it is not expanded through `RoleHierarchy`, so inheriting it is impossible by construction — and never applies to an anonymous identity (ADR-007).

## Consequences

### Positive
- No privilege-escalation path from role naming.
- Every privileged bypass is individually visible.

### Negative
- Behaviour change: applications relying on the implicit `superadmin` must pass `new AuthorizerConfiguration(bypassRole: 'superadmin')` — ideally a role name tenants cannot create.

## References
- OWASP ASVS 5.0.0 V8 (8.4.1, 8.4.2) and V16 (16.3.3).
