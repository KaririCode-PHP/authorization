# ADR-007 — Type Against kariricode/contract 2.11

| Field | Value |
|---|---|
| Status | Accepted — 2026-10-01; the exception bases and codes are amended by ADR-010 (2026-11-27) |
| Component | kariricode/authorization 4.0 |
| Standards | Spec V4.3.3 §8.4, §18, §31, E-036, E-040, E-044, E-047 · OWASP ASVS 5.0 10.3.2 |
| Related | kariricode/contract ADR-005 (cross-cutting contracts, 2.11.0) |

## Context

The component required `kariricode/authenticator` and typed against its concrete `KaririCode\Authenticator\ValueObject\Identity` (`id`, `tenantId`, `email`). Three things changed in the ecosystem:

1. The authenticator was rewritten: its identity is now `subject`, `roles`, `scopes`, `claims`, with an `AnonymousIdentity` null object; the old class no longer exists, so this component no longer compiled against it.
2. kariricode/contract 2.11.0 moved that shape to `KaririCode\Contract\Security\Identity`, and its migration plan states: *authorization — drop the require on kariricode/authenticator; type against `Contract\Security\Identity`*.
3. Contract 2.11.0 also defines six exception families (`Validation`, `NotFound`, `Configuration`, `Protocol`, `ContainerFailure`, `Runtime`); Spec V4.3.3 §8.4 requires every component exception to implement exactly one.

## Decision

1. Require `kariricode/contract: ^2.11`; drop `kariricode/authenticator`. Every signature uses `Contract\Security\Identity`. Inter-component coupling now goes through the contract only (Spec V4.3.3 §31).
2. Anonymous callers are identities (`isAnonymous()`), never null. They flow through the same pipeline and receive only what a policy explicitly grants. The role bypass never applies to them, even if an implementation reports the role.
3. Exceptions implement one family each: `PolicyNotFoundException` → Configuration, `UnresolvableResourceException` → NotFound, `AuditFailedException` → Runtime, `InvalidContextException` → Validation (malformed requests, 7340–7349), `InvalidConfigurationException` → Configuration (inconsistent setup, 7350–7369). They are raised through named factories only — no `throw new` at throw sites — and every message starts with `[AZ_73xx]`, the ecosystem's code-prefix convention (`[DF_51xx]`, `[RL_83xx]`, `[CB_71xx]`).
4. `AccessDeniedException` is removed. No family maps to 403, and a denial is an expected outcome — the error model of Spec V4.3.3 §8 uses a result object for it. The edge maps `AuthorizationResult` to its transport (HTTP 403, gRPC PERMISSION_DENIED, CLI exit code), as the authenticator's HTTP middleware already does for 401.
5. `AclEntry::$identityId` becomes `$subject`; `AuthorizationContext::getAttribute()` becomes `attribute()` (§18 bans accessors; mirrors `Identity::claim()`).
6. `#[RequiresScope]` makes delegated authorization (OAuth scopes) declarable next to `#[RequiresPermission]` (ASVS 5.0.0 10.3.2).
7. `composer.json` declares `extra.kariricode.{arfa, asvs, spec}` (Spec V4.3.3 §4, E-044).

## Alternatives Considered

| Alternative | Why not |
|---|---|
| Keep `AccessDeniedException` implementing `ExceptionInterface` directly | the contract forbids implementing the root directly; the edge could not map it |
| Map denial to `Validation` (422) | wrong semantics: the request is valid, the caller lacks rights |
| Propose a `Forbidden` family in contract 2.12 | possible later; until then a result object is the conformant form |
| Read the identity from `ContextStorage` inside the authorizer | hidden input; explicit parameters keep the authorizer testable and protocol-agnostic (P4) |

## Consequences

### Positive
- The component installs and compiles against the current ecosystem; no sibling component is required.
- Edges map the remaining exceptions by family without knowing this component.

### Negative
- Breaking change for callers of `AccessDeniedException`, `getAttribute()` and `AclEntry::$identityId`.
- kariricode/contract 2.11.0 is not yet on Packagist (latest there: 2.8.6); until it is, consumers need a path or VCS repository.
- Tenant data is a claim: logging reads it from a configurable claim (`tenant_id` by default).

## References
- kariricode/contract 2.11.0, ADR-005 "Cross-cutting contracts".
- KaririCode Specification V4.3.3 — §4, §8.4, §18, §31; errata E-036, E-040, E-044, E-047.
- OWASP ASVS 5.0.0 V10.3 OAuth Resource Server; RFC 6749 §3.3; RFC 9068.
