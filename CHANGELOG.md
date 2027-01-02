# Changelog

All notable changes to `kariricode/authorization` are documented here.
The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **Breaking:** `PolicyRegistry` refuses `'*'` as a resource type, with the new code
  AZ_7361. It was never a wildcard, so a policy registered under it was asked for no
  ordinary resource. Register a policy for every type with `withGlobalPolicy()`.
- `kariricode/contract` ^3.0 is required, and 2.x is no longer accepted. This package used none of the types
  that 3.0 removes, so nothing else changes with it. While another package of a project asks for 2.x,
  Composer keeps the release before this one.

### Fixed

- The library calls `recordBypass()` and `hasAclPermission()` by position, so an
  audit sink or an ACL loader may name its parameters as it likes. Before, another
  name ended in an `Error` or in `AuditFailedException`.

### Documentation

- SECURITY.md has a section on the supply chain: the runtime dependencies, the locks and
  what CI and a release check.
- SPEC-001 calls ARFA level 1 by its name in the standard, Core.

## [5.3.0] — 2026-12-28

### Fixed

- `RoleHierarchy` accepts a role with a numeric name, such as `'1'`, and
  `PolicyRegistry::descriptors()` lists a policy of a numeric resource type.
  Both raised a `TypeError`; the decisions for such a type were right.
- The message of 7352 (empty resource type) names `withGlobalPolicy()`. It named
  `PolicyDescriptor::GLOBAL`, which is not a key for `withTypePolicy()`.

### Changed

- **`kariricode/exception` ^3.0 is required.** 2.x is no longer accepted, because its support ends.
  Exception 3.0 changes no class, family, code or message of the exceptions of this package. Only code that
  uses `InvalidCodeBlockException`, `InvalidErrorCodeTableException` or `InvalidFailureException` of
  `kariricode/exception` may have to change: 3.0 replaces the last two by six classes, and every one is
  built by a named constructor. See its
  [upgrade guide](https://github.com/KaririCode-PHP/exception/blob/main/UPGRADE.md#upgrading-from-2x-to-30).
- The package declares KaririCode Specification 4.11.0 (`extra.kariricode.spec`), and its quality
  record is [QD-V4110-COMPLIANCE](docs/quality/QD-V4110-COMPLIANCE.md). CI runs the gates with
  KaririCode DevKit 1.15.0, pinned by version and SHA-256.

### Documentation

- The README, SPEC-001 §4.1 and `AuthorizationMiddleware` recommend deciding
  by the route (`_route`) instead of the path. A path has other spellings, such
  as `//invoices/7`, that a comparison in the Authorization slot can miss;
  there, the closure returns null only for the paths known to be public.
- `AclLoader` and `AuthorizationAuditLogger` say that the library calls
  `hasAclPermission()` and `recordBypass()` with named arguments: an
  implementation keeps the parameter names of the interface.
- SECURITY.md, the threat model and SPEC-001 no longer list the `#[Requires…]`
  attributes as controls: no code of this package reads them.
- The README and the docblocks say that a type policy is asked only when the
  call names a resource of that type, and that `'*'` is not a wildcard in
  `withTypePolicy()`.
- SECURITY.md and SPEC-001 no longer list `RoleLoader` as a tenant control: no
  code of this package calls it.
- The README opens with what the library is for, its use cases and its
  feature families (Specification 4.11.0 §17.2, E-101).

### Tests

- The `fail-closed` group covers the refusals of `AuthorizationMiddleware`, and
  new tests cover the scope, the verdicts and the pre-check of a policy and the
  two constant policies.
- The build checks cognitive complexity with KaririCode Devkit (Specification
  4.10.1, E-099).

## [5.2.1] — 2026-12-20

### Documentation

- Route private vulnerability reports to security@kariricode.org and clarify the
  support boundaries in `SECURITY.md`. No runtime changes.

## [5.2.0] — 2026-12-18

The HTTP edge (ADR-012). Nothing a 5.1 caller uses changes.

### Added

- `Integration\Http\AuthorizationMiddleware`, a PSR-15 middleware for the
  framework's `MiddlewareSlot::Authorization` or for a route: it reads the
  identity the authentication middleware put on the request, asks a closure
  of the application for the `AuthorizationContext`, and lets the request
  through only when the authorizer grants it, with the result in the
  `authorization_result` attribute. A request the closure maps to no context
  goes on without a decision.
- `AccessDeniedException` (7370, PermissionDenied: 403) for a refused
  authenticated identity, `AuthenticationRequiredException` (7371,
  Unauthenticated: 401) for a refused anonymous caller, and
  `IdentityMissingException` (7372, Configuration: 500) for a request that
  reaches the edge without an identity. The middleware throws them and the
  error boundary encodes them as RFC 9457 problem details (Specification
  ADR-001); the action and the attribute are typed data, the messages fixed.
- `AzCode::AccessDenied`, `AuthenticationRequired` and `IdentityMissing`, in
  the new range 7370–7379. 7300–7309, the codes of the 3.x
  `AccessDeniedException`, stay reserved.

### Changed

- Requires `kariricode/contract` ^2.14 and `kariricode/exception` ^2.1, the
  first releases with the PermissionDenied and Unauthenticated families, and
  `psr/http-message` ^2.0, `psr/http-server-handler` ^1.0 and
  `psr/http-server-middleware` ^1.0, interfaces only.

## [5.1.0] — 2026-12-17

Conformance with KaririCode Specification 4.8.1 (ADR-011). Nothing a 5.0
caller uses is removed.

### Added

- Typed failure data: `InvalidConfigurationException::$policyName`, `$role`,
  `$cycle`, `$attribute` and `$permission`;
  `PolicyNotFoundException::$resourceType` and `$policyName`.
- Instruction lanes `authorization-policy` and `authorization-rbac`, with
  their baseline in `tools/quality/devkit-instructions.json` and
  `composer perf-cachegrind` (§13.4); 5.1.0 counts the same instructions as
  5.0.0, within 0.12% under the JIT.
- `ExceptionShapeTest` and `TestNamesTest` in the conformance suite.

### Changed

- The messages of a duplicated policy name, a self-inheriting role, a role
  cycle, a malformed permission, an empty requirement and a missing policy
  state their rule and no longer repeat the identifier: read the typed data. Messages are not part
  of the compatibility promise (§32.3).
- `LoggingBridge` reads the tenant claim through a typed helper; the inline
  `@var` of `CacheBridge::remember()` names its tool limitation (E-077).
- One test takes a name without the `test` prefix (§19.8).
- CI runs KaririCode Devkit 1.9.0 from its release PHAR, checked by SHA-256;
  `composer.json` declares Specification 4.8.1.

## [5.0.0] — 2026-12-16

The folders of `src/` follow the project structure of the KaririCode
Specification (§31). No behaviour changes: the moved classes keep their
names and their code, and only their namespaces change.

### Changed

- **Breaking:** only the roles of §31 stay at the top of `src/`
  (`Contract`, `ValueObject`, `Core`, `Configuration`, `Exception`,
  `Event`, `Integration`, `Provider`, plus `Enum` and `Attribute`); the
  folders of the domain move under `Core/`. Update the imports:

  | 4.x | 5.0 |
  |---|---|
  | `KaririCode\Authorization\Policy\` | `KaririCode\Authorization\Core\Policy\` |

- The tests mirror the new folders.
- The lock moves to kariricode/contract 2.16.0 and kariricode/exception
  2.1.10.

### Added

- `tests/Conformance/ProjectStructureTest.php` keeps the folders of
  `src/` and `tests/` to §31 on every run; the §30 rule moves out of
  `ArfaConformanceTest` into `NamedArgumentsTest.php`, where every package
  keeps it.

## [4.0.1] — 2026-12-16

Declares KaririCode Specification 4.6.0. Nothing in the public API is
added, removed or renamed.

### Changed

- `composer.json` declares KaririCode Specification 4.6.0
  (`extra.kariricode.spec`), and `docs/quality/QD-V460-COMPLIANCE.md`
  records the gates it asks for.
- Every public type carries one tier of Specification §32.3 (`@api` or
  `@internal`); the README gains the Compatibility and Limits sections.
- The PHP examples of the README run in CI (`kcode docs:examples:run`).
- CI runs KaririCode Devkit 1.8.0 with the Specification 4.6 gates
  (`spec:check`, `perf:audit`), installs kcode with a verified checksum
  and pins every action by commit SHA.
- The README follows the KaririCode layout, with one license line.

## [4.0.0] — 2026-11-27

> **Consolidation note.** Earlier drafts of this file listed 4.0.1 and 4.0.2 as patch releases although they contained backward-incompatible changes. SemVer 2.0.0 §8 requires a major increment for those, so every review iteration is folded into the first 4.0.0 release. None of these versions has been tagged.

### Changed — breaking

- **Ecosystem contracts (ADR-007).** The component requires `kariricode/contract` ^2.11 and `kariricode/exception` ^2.0.2, and no longer `kariricode/authenticator`; every signature types against `KaririCode\Contract\Security\Identity` (`subject`, `roles`, `scopes`, `claims`). The authenticator's former `ValueObject\Identity` (`id`, `tenantId`) no longer exists.
- `AccessDeniedException` is removed: a denial is an `AuthorizationResult`, and the edge maps it to its transport (Spec V4.3.3 §8; no contract family maps to 403). Codes 7300–7309 stay reserved.
- `AuthorizationContext::getAttribute()` is `attribute()` (Spec V4.3.3 §18 bans accessors; mirrors `Identity::claim()`).
- `AclEntry::$identityId` is `$subject`.
- `UnresolvableResourceException::ownershipRequired()` (7321) is removed; the remaining factory has a generic message.
- `composer.json` metadata moves to `extra.kariricode.{arfa, asvs, spec, error-code-range}` (Spec V4.3.3 §4, E-044).
- Invalid input raises `InvalidContextException` and inconsistent setup `InvalidConfigurationException` instead of `\InvalidArgumentException`.
- **Exceptions on the kariricode/exception bases (ADR-010).** The five exceptions extend the kariricode/exception 2.0 base of their family; the codes are `AzCode` cases in block 7300–7499 (prefix AZ), as CODE-BLOCKS.md of kariricode/exception registers it. `$errorCode` is the `AzCode` case, where it was the integer; `getCode()` returns the integer. The abstract `AuthorizationException` and the code constants are removed; the SPL parent follows the family.
- `AuthorizationManager` is now `Core\LayeredAuthorizer(policies, audit, fallback, configuration)`: Spec §29.2 forbids "Manager" names and §13 caps parameters at four. RBAC/ACL loaders move to `Core\FallbackLayers`; strategy and bypass role to `Configuration\AuthorizerConfiguration`.
- Namespaces `Guard\` → `Core\` and `Bridge\` → `Integration\` (Spec §31 project structure).
- The audit logger is required. `recordDecision(context, result)` and `recordBypass(context, result, bypassRole)`; the never-passed `$requestId` is replaced by `AuthorizationContext::$correlationId`.
- `Authorizer::can()` / `check()` accept `ResourceIdentifier|ResourceOwner|string|null` only (ADR-003).
- `ResourceOwner` declares PHP 8.4 interface properties `$resourceType` and `$resourceId` instead of getters.
- `AclLoader::hasAclPermission()` receives the evaluation instant `$at`.
- `PolicyRegistry` and `RoleHierarchy` are immutable: `withTypePolicy()`, `withGlobalPolicy()`, `new RoleHierarchy([...])`.
- `AccessStrategy::AnyOf` is XACML deny-unless-permit and `AccessStrategy::AllOf` is unanimous permit; previously they duplicated `GrantOverrides` and `DenyOverrides` (ADR-002).
- Events carry `AuthorizationContext` and `AuthorizationResult`; `PolicyEvaluated` is renamed `AuthorizationDecided`.
- `Permission` constructor is `(name, description)`; the scope is derived from the name.
- `AuthorizationContext::forClass()` / `forInstance()` removed — use the constructor with named arguments.

### Added

- Ecosystem V4.3.3 conventions (ADR-008): `InvalidContextException` (Validation, 7340–7349) and `InvalidConfigurationException` (Configuration, 7350–7369) replace every `throw new \InvalidArgumentException`; all throw sites use named factories; messages start with `[AZ_73xx]`; every type docblock states role, preconditions, thread-safety, side effects, example, references and `@since`; named arguments at every call with three or more arguments.
- Toolchain through KaririCode Devkit with the root configs (ADR-009): the ecosystem `tools/complexity.php`, cognitive complexity through PHPStan, the named-argument rule in the conformance suite, secret scan with self-test, CycloneDX 1.5 SBOM, SHA-pinned CI with the suites also on PHP 8.5 and the lowest dependencies, `composer validate --strict` and the audit of both locks in `composer security`; `composer.lock` committed; `CONTRIBUTING.md`, `SECURITY.md`, `docs/quality/QD-V433-COMPLIANCE.md`, ADR-008, ADR-009.
- `Exception\AzCode`, the code table, checked against the registry by `CodeBlockRegistryTest`.
- `#[RequiresScope]`: OAuth scope requirements next to permissions (OWASP ASVS 5.0 10.3.2).
- Each exception implements one `kariricode/contract` family: `PolicyNotFoundException` → Configuration, `UnresolvableResourceException` → NotFound, `AuditFailedException` → Runtime (Spec V4.3.3 §8.4).
- `LoggingBridge` logs `actor.anonymous` and reads the tenant from a configurable claim (`tenant_id` by default).
- `Exception\AuditFailedException` (7330), `Event\AccessBypassed`, `Configuration\AuthorizerConfiguration`, `Core\FallbackLayers`.
- `ResourceIdentifier::parse()`, `fromOwner()`, `SEPARATOR`; `AuthorizationContext::hasAttribute()` and `$correlationId`; `RoleHierarchy::satisfies()`; `PolicyDescriptor::GLOBAL`.
- `#[\Override]` on every implementing method.
- Test suites: unit, integration and conformance (124 tests), including the combining-algorithm truth table, a `fail-closed` group, contract-family, accessor, docblock and supply-chain checks.
- Tooling for the Spec V4.3.3 §29.1 gate: PHPStan level max, Psalm errorLevel 1, PER Coding Style, the AST analyzer in `tools/`, mutation testing with Infection (MSI ≥ 80%).
- ADR-005 (fail-closed audit), ADR-006 (opt-in role bypass), ADR-007 (ecosystem contracts); threat model (`docs/security/THREAT-MODEL.md`, Spec §24); SPEC-001 rewritten.

### Removed

- `kariricode/authenticator` requirement (replaced by the contract) and the unused `kariricode/contract ^4.0` constraint of the first draft.
- `AuthorizationResult::$isBypass` — a forgeable flag controlled audit routing.
- The `error_log()` fallback in the audit path.
- Scaffolding directories with literal brace names (`src/{Attribute,Bridge,...}`, `{docs/adr,...}`).

### Fixed

- Pipeline fall-through: a composite whose policies all abstained returned a terminal deny, making RBAC and ACL unreachable.
- `CompositePolicy` evaluated non-applicable delegates in four of five strategies.
- `CompositeAuthorizationAuditLogger` rebuilt failures as `RuntimeException($e->getMessage(), $e->getCode())`: a `TypeError` for `PDOException` (string SQLSTATE) and lost stack traces.
- `CacheBridge::remember()` check-then-get race; `get()` conflated stored nulls with misses.
- `AclEntry::grants()` read the wall clock inside a value object.
- `AuthorizationContext` replaced an explicit `null` attribute with the default.
- `Permission` accepted empty segments (`post.`); `ResourceIdentifier` accepted `#` in types; `RoleHierarchy` accepted empty names and duplicate edges.
- `LoggingBridge` logged an abstention as "Authorization denied".
- `PolicyRegistry` silently let two distinct policies share a name.
- Incorrect citations: "OWASP ASVS §4.1.2" for error messages (now ASVS 5.0 16.5.1), "XACML §7.12–7.15" for combining algorithms (Appendix C), "three-valued XACML" (XACML has four decision values).

### Security

- Audit failures withhold the decision instead of returning an unaudited grant (ADR-005; ASVS 5.0 16.5.3; OWASP Top 10:2025 A10).
- The role bypass is disabled by default and never applies to anonymous identities (ADR-006, ADR-007).
- Objects not implementing `ResourceOwner` no longer fall back to their class name as resource type (ADR-003).
- `AnyOf`/`AllOf` corrections and applicable-only voting change results only toward denial.
- Empty `#[RequiresPermission]`, `#[RequiresRole]` and `#[RequiresScope]` sets are rejected; `requireAll` over an empty set passed vacuously.
- Exception messages no longer echo resource identifiers (Spec V4.3.3 E-047).

### Migration from 3.1

- Voters, `Subject`/`Resource` models, the ExpressionLanguage engine and `AccessDecisionManager` are replaced by plain-PHP policies, the ecosystem `Identity` contract, `ResourceIdentifier` and `LayeredAuthorizer`.
