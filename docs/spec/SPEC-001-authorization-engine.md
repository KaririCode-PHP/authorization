# SPEC-001 — Authorization Engine

| Field | Value |
|---|---|
| Component | `kariricode/authorization` |
| Version | 5.3.0 |
| Architecture | ARFA 1.3 — Level 1 (Core: P1, P4, P5) |
| Code quality | KaririCode Specification 4.11.0 |
| Security target | OWASP ASVS 5.0 — Level 2 (Spec V4.3.3 §22 requires L2 for authorization) |
| Ecosystem contracts | `kariricode/contract` ^2.14 (`Security\Identity`, `Exception\*`) |
| Error codes | 7300–7499, prefix AZ (`Exception\AzCode`), as CODE-BLOCKS.md of kariricode/exception registers it; messages prefixed `[AZ_73xx]` |
| PHP | ^8.4 |
| Status | Revised 2026-12-28 (what the attributes do and do not do) |

## 1. Purpose and Scope

Decides whether an `Identity` may perform an action on a resource and records every decision. In scope: policy evaluation with combining algorithms, RBAC and ACL fallbacks, role hierarchy, audit trail, declarative attributes (permissions, roles, policies, OAuth scopes). Out of scope: authentication (`kariricode/authenticator`), the encoding of failures on a transport (the error boundary of each protocol: http, rest-api, grpc), storage of roles, permissions and ACL entries (loader implementations). In scope at the edge: the PSR-15 middleware that enforces a decision on an HTTP request (§4.1).

## 2. Decision Model

| `Decision` | XACML 3.0 value | Meaning |
|---|---|---|
| Granted | Permit | access allowed |
| Denied | Deny | access refused — terminal |
| Abstain | NotApplicable | no opinion — defer |
| — | Indeterminate | not modelled: evaluation errors propagate as exceptions (fail closed) |

A denial is an expected outcome and therefore a result, not an exception (Spec V4.3.3 §8). An edge that enforces it ends the request: the HTTP edge (§4.1) throws the PermissionDenied or Unauthenticated family, which each protocol encodes once (Specification ADR-001): HTTP 403 or 401, gRPC PERMISSION_DENIED or UNAUTHENTICATED, a CLI exit code.

## 3. Pipeline

```
authorize(context)
 ├─ 1 role bypass   configured, held, caller not anonymous → Granted   (ADR-006)
 ├─ 2 policies      applicable policies → CompositePolicy(strategy)
 │                  Granted | Denied → return · Abstain → continue
 ├─ 3 RBAC          FallbackLayers → PermissionLoader::hasPermission()
 ├─ 4 ACL           FallbackLayers → AclLoader::hasAclPermission(…, requestedAt)
 └─ 5 implicit deny closed world
 every outcome → audit (recordBypass | recordDecision) BEFORE return
 audit failure → AuditFailedException 7330, decision withheld        (ADR-005)
```

| # | Invariant | Verified by |
|---|---|---|
| I1 | `authorize()` never returns Abstain | `LayeredAuthorizerTest::nothingDecidingMeansImplicitDeny` |
| I2 | A policy Deny is never overridden by RBAC or ACL | `aPolicyDenyIsTerminalEvenWhenRbacWouldGrant` |
| I3 | Exactly one audit call per decision, chosen by the authorizer | `anOptInBypassSkipsPoliciesAndIsAuditedAsBypass` |
| I4 | No decision is returned unless it was audited | `fail-closed` group |
| I5 | The bypass is disabled unless configured and never applies to anonymous callers | `theRoleBypassIsDisabledByDefault`, `anAnonymousCallerNeverBypassesEvenIfItReportsTheRole` |
| I6 | Non-applicable policies never vote | `CompositePolicyTest::itIgnoresDelegatesThatDoNotApply` |
| I7 | ACL expiry is evaluated at `AuthorizationContext::$requestedAt` | `aclIsEvaluatedAtTheContextInstant` |

Anonymous callers are identities (`isAnonymous()`), never null; they hold no roles or scopes and receive only what a policy, the permission loader or the ACL loader grants.

## 4. Contracts

| Contract | Methods | Implemented by |
|---|---|---|
| `Contract\Security\Identity` (kariricode/contract) | `$subject`, `$roles`, `$scopes`, `$claims`; `hasRole()`, `hasScope()`, `claim()`, `isAnonymous()`… | authenticator (`Identity`, `AnonymousIdentity`) |
| `Authorizer` | `authorize()`, `can()`, `check()` | `Core\LayeredAuthorizer` |
| `Core\Policy` | `evaluate()`, `appliesTo()`, `policyName()` | `AbstractPolicy` subclasses, `CompositePolicy`, `Always*Policy` |
| `PolicyProvider` | `resolveForContext()`, `findByName()` (nullable, E-036), `descriptors()` | `Core\PolicyRegistry` |
| `PermissionLoader` | `loadForIdentity()`, `hasPermission()` | application |
| `AclLoader` | `loadForResource()`, `hasAclPermission(…, $at)`, called by position | application |
| `RoleLoader` | `loadByName()`, `loadMany()` | application |
| `AuthorizationAuditLogger` | `recordDecision()`, `recordBypass()`, both called by position | `Integration\*Bridge`, composite |
| `ResourceOwner` | properties `$resourceType`, `$resourceId` `{ get; }` | domain entities |

### 4.1 The HTTP edge

`Integration\Http\AuthorizationMiddleware` (PSR-15, ADR-012) takes the `Authorizer`, a closure `(ServerRequestInterface, Identity): ?AuthorizationContext` and the name of the identity attribute (`identity`). Per request:

| Situation | Outcome |
|---|---|
| no `Identity` on the attribute | `IdentityMissingException` 7372 (Configuration); the authorizer is not asked |
| the closure returns null | the request goes on; the authorizer is not asked |
| `authorize()` grants | the request goes on with the result in `authorization_result` |
| denied or abstained, identity authenticated | `AccessDeniedException` 7370 (PermissionDenied) |
| denied or abstained, identity anonymous | `AuthenticationRequiredException` 7371 (Unauthenticated) |

It writes no response; the error boundary encodes the families as RFC 9457 problem details, 401 with the configured `WWW-Authenticate` challenge (kariricode/http ADR-008). In the framework's `MiddlewareSlot::Authorization` no route is matched yet; piped into kariricode/http's `RouterRequestHandler` or named as a route's middleware, the closure also reads `_route` and the route parameters. A decision about one resource belongs there: a path has several spellings, so in the slot the closure returns null only for paths known to be public.

Resource arguments are typed `ResourceIdentifier|ResourceOwner|string|null`; strings are `"type"` or `"type#id"` references (ADR-003). ABAC attributes are read with `AuthorizationContext::attribute()`, which, like `Identity::claim()`, returns an explicit null as null.

## 5. Combining Algorithms

Only applicable delegates vote; evaluation is lazy; the first delegate carrying the winning verdict is returned. Rationale in ADR-002.

| Applicable verdicts | FirstApplicable | DenyOverrides | GrantOverrides | AnyOf | AllOf |
|---|---|---|---|---|---|
| none applicable | Abstain | Abstain | Abstain | Deny | Abstain |
| only Abstain | Abstain | Abstain | Abstain | Deny | Deny |
| Grant + Abstain | Grant | Grant | Grant | Grant | Deny |
| Deny + Abstain | Deny | Deny | Deny | Deny | Deny |
| Grant + Deny | first in order | Deny | Grant | Grant | Deny |
| only Grant | Grant | Grant | Grant | Grant | Grant |

FirstApplicable = XACML 3.0 C.8; DenyOverrides = C.2 (default); GrantOverrides = C.4; AnyOf = C.6 deny-unless-permit; AllOf = KaririCode unanimity rule.

## 6. Error Codes and Exception Families

Every concrete exception extends the kariricode/exception base of exactly one family of `kariricode/contract` (Spec V4.3.3 §8.4), so an edge maps it without knowing this component; `$errorCode` is its `AzCode` case and `getCode()` the number (ADR-010).

| Code | `AzCode` case | Exception / factory | Family | HTTP |
|---|---|---|---|---|
| 7300–7309 | — | reserved (the 3.x `AccessDeniedException`, removed by ADR-007; not reused, ADR-012) | — | — |
| 7310 | `PolicyNotFoundForResourceType` | `PolicyNotFoundException::forResourceType()` | Configuration | 500 |
| 7311 | `PolicyNotFoundByName` | `PolicyNotFoundException::byName()` | Configuration | 500 |
| 7320 | `UnresolvableResource` | `UnresolvableResourceException::notFound()` | NotFound | 404 |
| 7330 | `AuditSinkFailed` | `AuditFailedException::fromFailures()` | Runtime | 503 |
| 7340 | `EmptyAction` | `InvalidContextException::emptyAction()` | Validation | 422 |
| 7341 | `MalformedResource` | `InvalidContextException::malformedResource()` | Validation | 422 |
| 7350 | `EmptyBypassRole` | `InvalidConfigurationException::emptyBypassRole()` | Configuration | 500 |
| 7351 | `DuplicatePolicyName` | `InvalidConfigurationException::duplicatePolicyName()` | Configuration | 500 |
| 7352 | `EmptyResourceType` | `InvalidConfigurationException::emptyResourceType()` | Configuration | 500 |
| 7353 | `EmptyComposite` | `InvalidConfigurationException::emptyComposite()` | Configuration | 500 |
| 7354 | `EmptyRoleName` | `InvalidConfigurationException::emptyRoleName()` | Configuration | 500 |
| 7355 | `SelfInheritance` | `InvalidConfigurationException::selfInheritance()` | Configuration | 500 |
| 7356 | `RoleCycle` | `InvalidConfigurationException::roleCycle()` | Configuration | 500 |
| 7357 | `EmptyRequirement` | `InvalidConfigurationException::emptyRequirement()` | Configuration | 500 |
| 7358 | `MalformedPermission` | `InvalidConfigurationException::malformedPermission()` | Configuration | 500 |
| 7359 | `EmptyAclSubject` | `InvalidConfigurationException::emptyAclSubject()` | Configuration | 500 |
| 7360 | `EmptyPolicyName` | `InvalidConfigurationException::emptyPolicyName()` | Configuration | 500 |
| 7361 | `WildcardResourceType` | `InvalidConfigurationException::wildcardResourceType()` | Configuration | 500 |
| 7362–7369 | — | reserved | — | — |
| 7370 | `AccessDenied` | `AccessDeniedException::forAction()` | PermissionDenied | 403 |
| 7371 | `AuthenticationRequired` | `AuthenticationRequiredException::forAction()` | Unauthenticated | 401 |
| 7372 | `IdentityMissing` | `IdentityMissingException::notOnRequest()` | Configuration | 500 |
| 7373–7499 | — | reserved | — | — |

Every message starts with `[AZ_73xx]` (ecosystem convention, as `[DF_51xx]`, `[RL_83xx]`, `[CB_71xx]`); exceptions are raised through named factories only. Messages never echo request-derived values (E-047): `UnresolvableResourceException` keeps the identifier in `$resourceType`/`$resourceId`, the edge exceptions keep the action in `$action` and the attribute in `$attribute`; configuration identifiers defined in code (policy, role or permission names) may appear in configuration errors.

## 7. Audit Trail and Observability

| Path | Log record (`LoggingBridge`) | Events (`EventDispatcherBridge`) |
|---|---|---|
| Granted | INFO `authz.decision` | `AuthorizationDecided`, `AccessGranted` |
| Denied | WARNING `authz.decision` | `AuthorizationDecided`, `AccessDenied` |
| Bypass | WARNING `authz.bypass` | `AuthorizationDecided`, `AccessGranted`, `AccessBypassed` |
| Abstain (direct calls only) | INFO `authz.decision` | `AuthorizationDecided` |

Log fields: `event.type`, `actor.id` (the identity's `subject`), `actor.anonymous`, `actor.tenant_id` (configurable claim, `tenant_id` by default), `authz.action`, `authz.resource_type`, `authz.resource_id`, `authz.decision`, `authz.policy`, `authz.reason`, `correlation.id`, `timestamp` (ISO 8601 with offset), plus `authz.bypass_role`. Events carry the complete context and result.

## 8. Security Requirements Mapping (OWASP ASVS 5.0)

| Req. | Level | How the component supports it | Coverage |
|---|---|---|---|
| 8.1.1 | 1 | Rule model documented here and in ADR-001/002 | shared |
| 8.2.1 | 1 | Permissions via RBAC; closed-world deny. `#[RequiresPermission]` only declares a need: the application's middleware enforces it | yes |
| 8.2.2 | 1 | Instance policies and ACL; policy Deny terminal over role grants | yes |
| 8.2.3 | 2 | Field-level rules only by action naming (`invoice.amount.write`) | partial |
| 8.3.1 | 1 | Server-side library; attributes must be trusted server facts | yes |
| 8.3.2 | 3 | Revocation latency depends on caches; guidance in `CacheBridge`/`PermissionLoader` | guidance |
| 8.4.1 | 2 | Global policies run for every resource type, before RBAC and ACL; bypass opt-in. The tenant-boundary policy and tenant-scoped loaders are the application's | yes (with app policy and loaders) |
| 10.3.2 | 2 | `Identity::hasScope()` in the application's policies. `#[RequiresScope]` only declares a need: the application's middleware enforces it | yes (with app policy or middleware) |
| 10.3.3 | 2 | ACL and loaders key on `subject`; multi-issuer deployments combine `iss` + `sub` | guidance |
| 16.2.1 | ≤2 | who / what / where / when in every record | yes |
| 16.2.2 | ≤2 | offset-qualified ISO 8601 timestamps | yes |
| 16.3.2 | ≤2 | every decision recorded; denials at WARNING | yes (L3: all decisions) |
| 16.3.3 | ≤2 | bypasses recorded separately (`AccessBypassed`) | yes |
| 16.5.1 | ≤2 | generic exception messages | yes |
| 16.5.3 | ≤2 | fail closed: implicit deny, propagating errors, audit-before-return | yes |

Threat model: `docs/security/THREAT-MODEL.md` (Spec V4.3.3 §24).

## 9. ARFA 1.3 Conformance (Level 1)

| Principle | Status | Evidence |
|---|---|---|
| P1 Immutable State | ✓ | VOs, events, configuration `final readonly` without hooks (E-040); registry and hierarchy return new instances; no static state (conformance test) |
| P2 Reactive Flow | n/a | Level 1 |
| P3 Adaptive Context | n/a | Level 1 |
| P4 Protocol Agnosticism | ✓ | no transport types outside `Integration\Http`; denial is a result; the PSR-15 edge throws contract families that each protocol encodes (ADR-012); attributes are metadata |
| P5 Continuous Observability | partial | structured logs and domain events correlated by `correlationId`; metrics derivable from events; traces and profiles are host concerns |

## 10. Quality Gate (Specification §29.1)

Toolchain and rationale: ADR-008 and ADR-009. The results of this version are in
[QD-V4110-COMPLIANCE](../quality/QD-V4110-COMPLIANCE.md); the table keeps those of 2026-11-27, of version 4.0.0.

| Check | Command | Criterion | Result (2026-11-27, PHP 8.4.28) |
|---|---|---|---|
| Static analysis | `composer phpstan` | level max, 0 errors; cognitive ≤ 15 | 0 errors (src, tests, tools) |
| Code style | `composer cs-check` | PER Coding Style | clean (`@PER-CS3x0`; the spec pins 3.1) |
| Complexity | `composer complexity`, `composer test-conformance` | §13 budgets, §30 named arguments | 162 methods within cyclomatic ≤ 10, nesting ≤ 3, parameters ≤ 4; 0 positional 3+ calls |
| Tests | `composer test` | 100% green | 129 tests (unit 111, integration 1, conformance 17) |
| Conformance | `composer test-conformance` | all §29.2 rules | 17 tests, green |
| Type coverage | `composer psalm` | strict, 0 errors | 0 errors (99.89% inferred; identity claims are `mixed` by contract) |
| Security | `composer security` | §24 | valid manifest, 0 advisories in either lock, 0 secrets, fail-closed group green |
| Mutation | `composer mutation` | MSI ≥ 80% | 366 mutants, MSI 88.8%, covered MSI 98.5%; 5 equivalent escapes documented |
| SBOM | `composer sbom` | CycloneDX 1.5 | 2 runtime and 105 development components |

Gates G4, G5, the exception-family rule and §30 are enforced by `tests/Conformance`. The first CI run passed (run 46091023022); the signed tag is tracked in the QD.

## 11. Enum Justification (E-003)

`Decision`, `AccessStrategy` and `Effect` are **pure**: none is persisted or sent over a wire protocol. `AzCode` is int-backed, because kariricode/exception's `ErrorCode` extends `BackedEnum`; its values are the error codes logs and edges read (ADR-010). Configuration files referencing a strategy by name resolve it with `constant(AccessStrategy::class . '::' . $name)`.

## 12. File Inventory

| Directory | Files | Types |
|---|---|---|
| `src/Attribute` | 5 | RequiresPermission, RequiresRole, RequiresScope, RequiresPolicy, RequirementList (internal) |
| `src/Configuration` | 1 | AuthorizerConfiguration |
| `src/Contract` | 8 | Authorizer, Policy, PolicyProvider, PermissionLoader, AclLoader, RoleLoader, AuthorizationAuditLogger, ResourceOwner |
| `src/Core` | 4 | LayeredAuthorizer, FallbackLayers, PolicyRegistry, RoleHierarchy |
| `src/Enum` | 3 | Decision, AccessStrategy, Effect |
| `src/Event` | 4 | AuthorizationDecided, AccessGranted, AccessDenied, AccessBypassed |
| `src/Exception` | 9 | AzCode (the code table), PolicyNotFound-, UnresolvableResource-, AuditFailed-, InvalidContext-, InvalidConfiguration-, AccessDenied-, AuthenticationRequired-, IdentityMissingException, on the kariricode/exception bases |
| `src/Integration` | 4 | LoggingBridge, EventDispatcherBridge, CompositeAuthorizationAuditLogger, CacheBridge |
| `src/Integration/Http` | 1 | AuthorizationMiddleware (PSR-15) |
| `src/Core/Policy` | 4 | AbstractPolicy, CompositePolicy, AlwaysGrantPolicy, AlwaysDenyPolicy |
| `src/ValueObject` | 7 | AuthorizationContext, AuthorizationResult, ResourceIdentifier, Permission, Role, AclEntry, PolicyDescriptor |
| **src total** | **50** | ≈ 3.8k lines (docblocks included) |
| `tests` | 25 | Unit, Integration, Conformance, Support — 148 tests |
| `tools` | 1 | the complexity baseline `kcode complexity` reads (dev only) |

## 13. Ecosystem Integration

| Dependency | Coupling | Note |
|---|---|---|
| `kariricode/contract` ^2.14 | `Security\Identity`, `Exception\{Configuration, NotFound, Runtime, Validation, PermissionDenied, Unauthenticated}` | runtime dependency (Spec V4.3.3 §31) |
| `kariricode/exception` ^3.0 | `ConfigurationException`, `NotFoundException`, `RuntimeException`, `ValidationException`, `PermissionDeniedException`, `UnauthenticatedException`, `ErrorCode`, `CodeBlock` | runtime dependency: the exception bases and the code table (ADR-010, ADR-012) |
| `psr/http-message` ^2.0, `psr/http-server-handler` ^1.0, `psr/http-server-middleware` ^1.0 | the interfaces `AuthorizationMiddleware` implements and reads | runtime dependency, interfaces only (ADR-012) |
| `kariricode/authenticator` | none at compile time | produces the `Identity` this component consumes |
| `Contract\Context\ContextStorage` | none at compile time | the edge reads `find(Identity::class)` and passes it to `can()` |
| Logging / PSR-3, events / PSR-14, cache / PSR-16 | closures passed to the bridges | no type imported |

Open: no `Provider/` yet. When the kernel consumes `Contract\DI\ServiceProvider`, an `AuthorizationServiceProvider` should bind `Authorizer`.

## 14. Performance

No latency figures are claimed; `composer perf-cachegrind` counts the instructions of a policy decision and of the RBAC fallback (ADR-011). Per decision: one `appliesTo()` per candidate policy, at most one `evaluate()` per applicable policy (lazy), at most one RBAC and one ACL lookup, and one audit call. Latency is dominated by loader and sink I/O.

## 15. Revision History

| Date | Change |
|---|---|
| 2026-03-08 | Initial 4.0 specification |
| 2026-09-29 | Deep review: distinct combining algorithms, fail-closed audit, opt-in bypass, typed resources, immutable registries, measured gate |
| 2026-10-01 | Spec V4.3.3 and contract 2.11: `Contract\Security\Identity`, exception families, `AccessDeniedException` removed, `#[RequiresScope]`, `extra.kariricode`, PER-CS 3.x, mutation testing, threat model |
| 2026-10-02 | Ecosystem V4.3.3 conventions: named factories only (`InvalidContextException`, `InvalidConfigurationException`), `[AZ_73xx]` prefixes, canonical docblocks, AST complexity with cognitive and named-argument checks, secret scan, SBOM, SHA-pinned CI, CONTRIBUTING, SECURITY, QD report (ADR-008) |
| 2026-11-27 | Toolchain through KaririCode Devkit, committed lock (ADR-009); exceptions on the kariricode/exception bases with the codes in `AzCode` (ADR-010) |
| 2026-12-17 | Specification 4.8.1: identifiers as typed data, instruction lanes (ADR-011) |
| 2026-12-18 | The HTTP edge: `AuthorizationMiddleware`, codes 7370–7372 on the PermissionDenied, Unauthenticated and Configuration families, PSR-7/PSR-15 interfaces (ADR-012) |
| 2026-12-28 | Corrections: the `#[Requires…]` attributes are declarations, not controls; the named arguments of two contracts |
| 2027-01-01 | `'*'` is refused as a resource type (7361); loaders and audit sinks are called by position |

## 16. References

- OASIS, *eXtensible Access Control Markup Language (XACML) Version 3.0*, 2013 — Appendix C.
- OWASP, *Application Security Verification Standard 5.0.0*, 2025 — V8, V10.3, V16.
- OWASP Top 10:2025 — A01, A10. OWASP Logging Vocabulary Cheat Sheet.
- IETF RFC 6749 §3.3 (scope); RFC 9068 (JWT access tokens).
- NIST SP 800-53 Rev. 5 — AU-5. ANSI/INCITS 359-2004 (RBAC).
- KaririCode Specification V4.3.3; kariricode/contract 2.11.0 ADR-005.
- McCabe (1976); Campbell, *Cognitive Complexity* (2018); SemVer 2.0.0; Keep a Changelog 1.1.0.
