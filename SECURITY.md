# Security Policy

## Policy boundaries

This policy covers official KaririCode releases and this repository's
published material. An upstream flaw is in scope even if first found in a
downstream application. Use synthetic data in reports; do not send credentials,
customer data, or production dumps.

Application teams review their integrations and operate their own deployments.
This policy does not offer incident response for third-party systems, a fixed
service level, or any additional warranty. It does not change the applicable
license, separate written agreements, or rights and obligations under
applicable law. This policy is not permission to test any system.

Report vulnerabilities privately, through GitHub's [security advisories](https://github.com/KaririCode-PHP/authorization/security/advisories/new) or to [security@kariricode.org](mailto:security@kariricode.org), not in a public issue. Include the affected version, a description and, if possible, a reproduction.

Supported version: the latest 5.x release.

Security-relevant behaviour of this package:

- deny by default: an undecided context is denied; a policy denial is terminal and cannot be overridden by role or ACL grants;
- the role bypass is disabled unless configured and never applies to anonymous identities;
- every decision is audited before it is returned; if the audit sink fails, the decision is withheld (fail closed);
- denials are results, not exceptions; exception messages never echo request data (Spec V4.3.3 E-047);
- a policy can require OAuth scopes with `Identity::hasScope()` (OWASP ASVS 5.0 10.3.2); the `#[Requires…]` attributes only declare a requirement, and protect nothing until the application reads them.

## Risk-based remediation targets

For supported releases, a confirmed vulnerability in this package, in a runtime
dependency or in the tools that build a release is corrected within these
calendar days, counted from the day its severity is confirmed (ASVS 5.0 V15.1.1):

| Priority | Remediation target |
|---|---|
| Critical or actively exploited | Immediate triage; within 7 days |
| High | Within 30 days |
| Medium | Within 90 days |
| Low | Within 180 days |

They are targets, not guarantees. Specification §24.6 applies as well: a report is
acknowledged within 7 days and triaged within 14, in private, and disclosure is
coordinated. A stricter deadline of another policy comes first. An exception
records its reason, the mitigation, an owner and an expiry date.

## Supply chain

- Runtime dependencies: `kariricode/contract` (the `Identity` interface),
  `kariricode/exception` (the bases of the exceptions) and the interfaces of PSR-7 and
  PSR-15 (`psr/http-message`, `psr/http-server-handler` and
  `psr/http-server-middleware`). `kariricode/authenticator` is suggested, not required.
- `composer.lock` and `devkit.lock` are committed. `composer security` audits the
  runtime and the toolchain, scans the tree for secrets and runs the fail-closed tests.
- `composer sbom` writes a CycloneDX 1.5 document; CI keeps it as a build artifact.
- CI checks the SHA-256 of KaririCode DevKit before it runs, pins every action by its
  full commit SHA and runs the dependency review on pull requests.
- Each release is a signed tag (Specification 4.11.0 §32.2).

## ASVS 5.0 requirement map

The target is level 2 (`extra.kariricode.asvs`). ASVS verifies applications, so each row names what the package does toward a requirement and what stays with the application. Requirement texts: [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0).

| Requirement | Level | What the package does | Left to the application | Evidence |
|---|---|---|---|---|
| V8.1.1 authorization documentation | 1 | `PolicyRegistry::descriptors()` lists every policy with its resource type; the threat model documents the decision pipeline | write down which permission, role or policy each function and data item needs | `descriptorsListEveryRegistration`, [THREAT-MODEL.md](docs/security/THREAT-MODEL.md) |
| V8.2.1 function-level access | 1 | `LayeredAuthorizer` denies whatever no stage grants; `AuthorizationMiddleware` lets a request through only when the authorizer grants it, an abstention included in the refusals | map every route that needs a decision to its context in the middleware's closure. `#[RequiresPermission]`, `#[RequiresRole]` and `#[RequiresPolicy]` are not a control: no code of this package reads them, so write the middleware that does | `nothingDecidingMeansImplicitDeny`, `anAbstentionIsARefusal` |
| V8.2.2 data-specific access (IDOR, BOLA) | 1 | decisions take the resource (`ResourceIdentifier` or `ResourceOwner`); policies run before RBAC and ACL, and a policy denial is terminal, so no role grant overrides an ownership rule; malformed references are rejected | write the ownership policies and pass the resource on every call | `aPolicyDenyIsTerminalEvenWhenRbacWouldGrant`, `aMalformedResourceReferenceIsRejected` |
| V8.3.1 trusted service layer | 1 | decides on the server, over the `Identity` the authenticator produced; the HTTP edge refuses a request that reaches it without one instead of treating it as anonymous | build ABAC attributes from server-side data, never copy them from the request; run authentication before the edge | [THREAT-MODEL.md](docs/security/THREAT-MODEL.md), residual risks; `aRequestWithoutAnIdentityFailsAsAConfigurationError` |
| V8.4.1 cross-tenant controls | 2 | global policies, such as a tenant boundary, run for every resource type, before roles and access entries; the role bypass is off unless configured and never applies to anonymous callers | write the tenant-boundary policy; make the `PermissionLoader` and the `AclLoader` look up by tenant (`RoleLoader` takes a tenant id, but no code of this package calls it); scope cache keys by tenant (`CacheBridge`) | `resolutionIsTypeSpecificFirstThenGlobalFilteredAndDeduplicated`, `aRealisticSaasScenarioProducesTheExpectedDecisionsAndTrail`, `theRoleBypassIsDisabledByDefault`, `anAnonymousCallerNeverBypassesEvenIfItReportsTheRole` |
| V10.3.2 delegated authorization (scopes) | 2 | no control: `#[RequiresScope]` declares the token scopes a handler needs and refuses an empty list, but no code of this package reads it | read the attribute and check the scopes in a middleware, or call `Identity::hasScope()` in a policy | `scopesAreAllRequiredAndNeverEmpty` (the declaration only) |
| V16.2.1, V16.2.2 log metadata | 2 | `LoggingBridge` records who, what, where and when: subject, tenant, action, resource, decision, policy, reason, correlation id and a timestamp with its UTC offset | — | `logRecordsCarryWhoWhatWhereWhenAtTheRightLevel`, `bypassRecordsCarryTheFullLogSchema` |
| V16.2.5 sensitive data in logs | 2 | the record holds the fields above only: no ABAC attributes and no claim but the tenant | keep `authz.reason` away from end users | `LoggingBridge::fields()` |
| V16.3.2 failed authorization logged | 2 | every decision is audited before it is returned, denials and bypasses at warning, grants at info (also the level 3 wording: all decisions) | wire an audit sink | `aPolicyGrantIsReturnedAndAudited`, `anOptInBypassSkipsPoliciesAndIsAuditedAsBypass` |
| V16.5.1 generic error messages | 2 | the authorizer returns denials as results; the HTTP edge throws them as PermissionDenied or Unauthenticated with a fixed message, the action kept as typed data; no exception message carries request data (E-047) | install an error boundary that answers them with problem details (kariricode/http `ProblemDetailsMiddleware`) | `everyMessageCarriesItsCodePrefixAndNoRequestData`, `aResourceIdentifierNeverReachesTheMessage`, `anAuthenticatedIdentityThatIsRefusedIsAccessDenied` |
| V16.5.3 fail securely | 2 | an audit failure withholds the decision; exceptions from policies and loaders propagate; no `catch` fails open | answer `AuditFailedException` with 503 and alert | `anAuditFailureWithholdsTheDecision`, `anAuditFailureOnTheBypassPathAlsoFailsClosed`, `throwSitesUseNamedFactoriesAndNoCatchFailsOpen` |

Threat model: [docs/security/THREAT-MODEL.md](docs/security/THREAT-MODEL.md). Quality record: [docs/quality/QD-V4110-COMPLIANCE.md](docs/quality/QD-V4110-COMPLIANCE.md).
