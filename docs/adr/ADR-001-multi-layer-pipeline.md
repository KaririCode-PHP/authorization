# ADR-001 — Multi-Layer Authorization Pipeline

| Field | Value |
|---|---|
| Status | Accepted — revised 2026-09-29 |
| Component | kariricode/authorization 4.0 |
| Standards | ARFA 1.3 · KaririCode Spec V4.3.3 · OWASP ASVS 5.0.0 V8 |
| Related | ADR-002, ADR-005, ADR-006, ADR-007 |

## Context

Real applications mix three authorization models: contextual rules (ownership, tenant boundaries, business hours), coarse role permissions (RBAC) and per-instance grants (ACL). Frameworks usually offer one and leave the composition to each application — Laravel Gates evaluate closures/policies, Symfony Voters vote with a strategy; neither defines how RBAC and ACL interact with contextual rules. Ad-hoc composition is where authorization bugs live: a role grant that silently overrides an ownership rule is a textbook BOLA/IDOR defect (ASVS 5.0.0 8.2.2).

## Decision

`LayeredAuthorizer` (formerly `AuthorizationManager`; renamed because Spec V4.3.3 §29.2 bans "Manager") evaluates a fixed pipeline:

| Stage | Source | Runs when | Can produce |
|---|---|---|---|
| 1 Role bypass | `AuthorizerConfiguration::$bypassRole` | configured (opt-in, ADR-006), held, caller not anonymous | Granted |
| 2 Policies | `PolicyProvider` → `CompositePolicy` | at least one policy applies | Granted / Denied / Abstain |
| 3 RBAC | `FallbackLayers` → `PermissionLoader` | stage 2 abstained | Granted / no opinion |
| 4 ACL | `FallbackLayers` → `AclLoader` | stage 3 did not grant | Granted / no opinion |
| 5 Implicit deny | closed world | nothing granted | Denied |

Rules:

1. A policy **Deny is terminal**: RBAC and ACL can only add grants to contexts no policy decided. `FallbackLayers` makes this structural — it never returns Denied and is only reached after an Abstain.
2. The pipeline **never returns Abstain**.
3. Exceptions from policies or loaders **propagate** (fail closed); there is no XACML *Indeterminate* value to swallow them into.
4. Every decision is audited before it is returned; audit failure withholds the decision (ADR-005).
5. The configured `AccessStrategy` applies to all resolved policies (type-specific first, then global).

## Consequences

### Positive
- Contextual rules can veto role grants — the property that prevents BOLA when roles are broad.
- One deterministic order, testable end to end (`tests/Integration/AuthorizationPipelineTest.php`).
- Every constructor stays within the Spec V4.3.3 §13 parameter budget: `LayeredAuthorizer(policies, audit, fallback, configuration)`.

### Negative
- A policy that should only restrict must return **Deny**; returning Abstain lets RBAC/ACL grant. This is documented on `Decision::Abstain` and `AbstractPolicy`.
- Adding a sixth layer requires changing the pipeline — intentionally; composition inside stage 2 is the extension point.

## References
- OASIS XACML 3.0 core (2013), decision values and Appendix C combining algorithms.
- OWASP ASVS 5.0.0 V8 Authorization — 8.2.1, 8.2.2, 8.3.1.
- NIST RBAC model, ANSI/INCITS 359-2004.
