# Threat Model — kariricode/authorization

Required by Spec V4.3.3 §24 (security conformance gate). Scope: the decision engine, its audit trail and its declarative attributes. STRIDE categories; each threat names the control and the test that holds it.

## Assets and Trust Boundaries

| Asset | Why it matters |
|---|---|
| Authorization decisions | a wrong grant is a data breach (OWASP Top 10:2025 A01) |
| Audit trail | evidence for detection and forensics (ASVS 5.0.0 V16) |
| Policy and role configuration | defines who may do what |

Trusted: the `Identity` produced by the authenticator, policies and loaders written by the application. Untrusted: request data — resource references, ABAC attributes copied from input, role names a tenant administrator can create.

## Threats

| # | STRIDE | Threat | Control | Verified by |
|---|---|---|---|---|
| T1 | Elevation | A role grant overrides an ownership or tenant rule (BOLA) | policy Deny is terminal; RBAC/ACL run only after an abstention (ADR-001) | `aPolicyDenyIsTerminalEvenWhenRbacWouldGrant` |
| T2 | Elevation | A tenant creates a role named like the bypass role | bypass disabled by default; opt-in name; never for anonymous callers (ADR-006) | `theRoleBypassIsDisabledByDefault`, `anAnonymousCallerNeverBypasses…` |
| T3 | Elevation | A resource of the wrong type skips its policies | resource argument typed; malformed references rejected (ADR-003) | `aMalformedResourceReferenceIsRejected` |
| T4 | Elevation | A broad token scope or a missing scope check | left to the application: check scopes in a policy (`Identity::hasScope()`) or in a middleware that reads `#[RequiresScope]`; no code of this package reads the attribute; scopes are a ceiling (ASVS 10.3.2) | `scopesAreAllRequiredAndNeverEmpty` |
| T5 | Elevation | An empty requirement list passes vacuously | attributes reject empty sets when they are instantiated; the application's middleware reads and enforces them | `anEmptyPermissionSetWouldPassVacuously…` |
| T6 | Repudiation | A grant leaves no audit record | audit before return; failure withholds the decision (ADR-005) | `fail-closed` group |
| T7 | Repudiation | A policy forges a bypass to suppress or fake audit | routing decided by the authorizer, no flag on the result | `anOptInBypassSkipsPoliciesAndIsAuditedAsBypass` |
| T8 | Information disclosure | Denial messages reveal policy internals or identifiers | results are internal; exception messages generic (ASVS 16.5.1, E-047) | `aResourceIdentifierNeverReachesTheMessage` |
| T9 | Denial of service | The audit sink is down | fail closed by design — availability traded for accountability; keep sinks local and fast | ADR-005 |
| T10 | Tampering | Stale cached permissions after revocation | short TTLs and eviction guidance (ASVS 8.3.2) | documentation only |

## Residual Risks

- ABAC attributes are trusted as given; the application must build them from server-side data (ASVS 8.3.1).
- Multi-issuer deployments must make `subject` unique across issuers, e.g. combining `iss` and `sub` (ASVS 10.3.3).
- Fail-closed audit converts an audit outage into an authorization outage (T9).
