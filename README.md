# KaririCode Authorization

[![CI](https://github.com/KaririCode-PHP/authorization/actions/workflows/ci.yml/badge.svg)](https://github.com/KaririCode-PHP/authorization/actions/workflows/ci.yml)
[![Packagist](https://img.shields.io/packagist/v/kariricode/authorization)](https://packagist.org/packages/kariricode/authorization)
[![PHP](https://img.shields.io/badge/PHP-%5E8.4-777BB4)](composer.json)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![ARFA](https://img.shields.io/badge/ARFA-1.3%20level%201-blue)](#conformance)
[![ASVS](https://img.shields.io/badge/ASVS-5.0%20level%202-blue)](SECURITY.md)
[![Spec](https://img.shields.io/badge/Spec-4.8.1-blue)](https://github.com/KaririCode-PHP/specification/releases/tag/v4.8.1)

Policies with XACML-aligned combining algorithms, RBAC, ACL and a fail-closed audit trail.

## Contents

- [Overview](#overview)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Writing policies](#writing-policies)
- [Combining algorithms](#combining-algorithms)
- [RBAC, role hierarchy and ACL](#rbac-role-hierarchy-and-acl)
- [Audit trail and events](#audit-trail-and-events)
- [Declarative attributes](#declarative-attributes)
- [HTTP edge](#http-edge)
- [Configuration](#configuration)
- [Limits](#limits)
- [Architecture](#architecture)
- [Ecosystem](#ecosystem)
- [Errors](#errors)
- [Conformance](#conformance)
- [Compatibility](#compatibility)
- [Development](#development)
- [Documentation](#documentation)
- [Security](#security)
- [Contributing](#contributing)
- [Changelog](#changelog)
- [License](#license)

## Overview

Most frameworks give you one model — Laravel Gates/Policies, Symfony Voters — and leave the interaction between contextual rules, roles and per-object grants to each application. That interaction is where broken object-level authorization comes from: a broad role grant silently overriding an ownership rule.

This component fixes the order once:

- **Policies decide first.** A policy Deny is terminal; roles and ACL entries can only add grants to contexts no policy decided.
- **Five distinct combining algorithms**, four of them from OASIS XACML 3.0 Appendix C, each verified by a 30-case truth table.
- **Secure defaults.** Closed-world deny, role bypass disabled unless configured, no guessing of resource types.
- **Audited or not at all.** Every decision is recorded before it is returned; if the audit sink fails, the decision is withheld.
- **One ecosystem identity.** It types against `KaririCode\Contract\Security\Identity`, not against any sibling component.

## Requirements

- PHP ^8.4
- [kariricode/contract](https://github.com/KaririCode-PHP/contract) ^2.14
- [kariricode/exception](https://github.com/KaririCode-PHP/exception) ^2.1 or ^3.0
- [psr/http-message](https://www.php-fig.org/psr/psr-7/) ^2.0, [psr/http-server-handler and psr/http-server-middleware](https://www.php-fig.org/psr/psr-15/) ^1.0 (interfaces only, for the HTTP edge)

## Installation

```bash
composer require kariricode/authorization
```

The runtime dependencies are `kariricode/contract` ^2.14, `kariricode/exception` ^2.1 or ^3.0 (the exception bases and the code table) and the PSR-7 and PSR-15 interfaces the HTTP edge implements.

## Usage

```php
// illustrative — PostPolicy, $identity and $logger are your application's
use KaririCode\Authorization\Core\LayeredAuthorizer;
use KaririCode\Authorization\Core\PolicyRegistry;
use KaririCode\Authorization\Integration\LoggingBridge;
use KaririCode\Contract\Security\Identity;

$authorizer = new LayeredAuthorizer(
    policies: new PolicyRegistry()->withTypePolicy('post', new PostPolicy()),
    audit: new LoggingBridge(info: $logger->info(...), warning: $logger->warning(...)),
);

$identity = $context->find(Identity::class) ?? throw new LogicException('Authentication did not run.');

if (!$authorizer->can($identity, 'post.delete', 'post#' . $postId, ['authorId' => $post->authorId])) {
    return $responses->forbidden(); // a denial is a result; the edge maps it to 403
}
```

`can()` returns a bool; `check()` returns the full `AuthorizationResult`; `authorize()` takes a prepared `AuthorizationContext` (use it for correlation ids and a fixed evaluation instant). Anonymous callers are identities too (`isAnonymous()`): they get only what a policy explicitly grants.

## Writing policies

Extend `AbstractPolicy`. Return a verdict for the actions you govern and `abstain()` for everything else — an abstention lets RBAC/ACL decide, a denial does not.

```php
use KaririCode\Authorization\Core\Policy\AbstractPolicy;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

final class PostPolicy extends AbstractPolicy
{
    public function policyName(): string
    {
        return 'PostPolicy';
    }

    public function appliesTo(AuthorizationContext $context): bool
    {
        return 'post' === $context->resource?->type;
    }

    protected function evaluateAction(AuthorizationContext $context): AuthorizationResult
    {
        return match ($context->action) {
            'post.delete' => $context->attribute('authorId') === $context->identity->subject
                ? $this->granted('Owner may delete.', $context)
                : $this->denied('Only the owner may delete.', $context),
            default => $this->abstain($context),
        };
    }
}
```

Attributes such as `authorId` are trusted server-side facts supplied by the caller — never raw client input (ASVS 5.0 8.3.1). Resources can be passed as `"type"`, `"type#id"`, a `ResourceIdentifier`, or an entity implementing `ResourceOwner`:

```php
// illustrative — a class of your application
final readonly class Post implements ResourceOwner
{
    public string $resourceType;

    public function __construct(public string $resourceId, public string $authorId)
    {
        $this->resourceType = 'post';
    }
}
```

## Combining algorithms

`AccessStrategy` controls how the verdicts of all applicable policies are combined. Non-applicable policies never vote.

| Applicable verdicts | FirstApplicable | DenyOverrides | GrantOverrides | AnyOf | AllOf |
|---|---|---|---|---|---|
| only Abstain | Abstain | Abstain | Abstain | Deny | Deny |
| Grant + Abstain | Grant | Grant | Grant | Grant | Deny |
| Grant + Deny | first in order | Deny | Grant | Grant | Deny |

- `DenyOverrides` (default) — XACML C.2.
- `FirstApplicable` — XACML C.8; register specific policies first.
- `GrantOverrides` — XACML C.4; for break-glass style overrides only.
- `AnyOf` — XACML C.6 deny-unless-permit: at least one policy must grant.
- `AllOf` — unanimity: every applicable policy must grant.

`AnyOf` and `AllOf` are closing strategies: when a policy applies, missing consent becomes a Deny and RBAC/ACL cannot grant. Full table: `docs/adr/ADR-002-combining-algorithms.md`.

```php
// illustrative — the two policies are your application's
use KaririCode\Authorization\Core\Policy\CompositePolicy;
use KaririCode\Authorization\Core\PolicyRegistry;
use KaririCode\Authorization\Enum\AccessStrategy;

$approval = new CompositePolicy([new TwoPersonRulePolicy(), new AmountLimitPolicy()], AccessStrategy::AllOf, 'InvoiceApproval');
$registry = new PolicyRegistry()->withTypePolicy('invoice', $approval);
```

## RBAC, role hierarchy and ACL

RBAC and ACL run only when the policy stage abstains. Provide your loaders through `FallbackLayers`:

```php
// illustrative — $policies, $identity and the authorizer of the first example
use KaririCode\Authorization\Core\FallbackLayers;
use KaririCode\Authorization\Core\RoleHierarchy;

$hierarchy = new RoleHierarchy([
    'admin'  => ['editor'],
    'editor' => ['viewer'],
]);

$authorizer = new LayeredAuthorizer(
    policies: $registry,
    audit: $audit,
    fallback: new FallbackLayers(permissions: $permissionLoader, acl: $aclLoader),
);
```

- `RoleHierarchy` is immutable and validated at construction (empty names, self-inheritance and cycles are rejected). Use `expandAll($identity->roles)` inside your `PermissionLoader` and `satisfies($identity->roles, 'editor')` in role middleware.
- ACL entries are keyed by `Identity::$subject`; `AclLoader::hasAclPermission()` receives the evaluation instant, so expiry is deterministic. With several token issuers, make subjects unique across them (ASVS 5.0 10.3.3).
- Cached permissions delay revocation — keep TTLs short and evict on change (ASVS 5.0 8.3.2). `CacheBridge` adapts any cache through closures.

## Audit trail and events

```php
// illustrative — $logger and $dispatcher are your application's
use KaririCode\Authorization\Integration\CompositeAuthorizationAuditLogger;
use KaririCode\Authorization\Integration\EventDispatcherBridge;

$audit = new CompositeAuthorizationAuditLogger(
    new LoggingBridge(info: $logger->info(...), warning: $logger->warning(...), tenantClaim: 'tenant_id'),
    new EventDispatcherBridge($dispatcher->dispatch(...)),
);
```

- Log records carry who / what / where / when with offset-qualified timestamps (ASVS 5.0 16.2.1, 16.2.2): `actor.id` is the identity's `subject`, `actor.anonymous` flags unauthenticated callers, `actor.tenant_id` comes from the configured claim.
- Events carry the full context and result: `AuthorizationDecided` (every decision), `AccessGranted`, `AccessDenied`, and `AccessBypassed` (alert on it).
- Audit failures fail closed: `AuditFailedException` (7330, family `Runtime`) — the edge answers 503; alert on it. See ADR-005 for the availability trade-off.

## Declarative attributes

```php
// illustrative — methods of your controller
#[RequiresPermission('post.create')]
public function create(Request $request): Response {}

#[RequiresScope('orders:write')]
#[RequiresPermission(['invoice.delete', 'billing.manage'], requireAll: true)]
public function destroy(Request $request, string $id): Response {}

#[RequiresRole('editor')]
#[RequiresPolicy('PostPolicy', action: 'post.publish')]
public function publish(Request $request, string $id): Response {}
```

Attributes are metadata; the host's middleware enforces them through `Authorizer` and `Identity`. `#[RequiresScope]` requires every listed scope from the access token (`hasAllScopes()`): scopes are delegated authorization and act as a ceiling next to the user's permissions (ASVS 5.0 10.3.2). Empty requirement lists are rejected when instantiated — an empty `requireAll` set would pass vacuously.

## HTTP edge

`Integration\Http\AuthorizationMiddleware` is a PSR-15 middleware for a route
or for the framework's `MiddlewareSlot::Authorization`. It reads the
identity the authentication middleware put on the request, asks your closure
what the request wants to do, and lets the request through only when the
authorizer grants it ([ADR-012](docs/adr/ADR-012-http-edge.md)).

```php
// illustrative: $authorizer is the Authorizer your application builds
use KaririCode\Authorization\Integration\Http\AuthorizationMiddleware;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\ResourceIdentifier;
use KaririCode\Contract\Security\Identity;
use Psr\Http\Message\ServerRequestInterface;

$middleware = new AuthorizationMiddleware(
    authorizer: $authorizer,
    context: static fn(ServerRequestInterface $request, Identity $identity): ?AuthorizationContext => match ($request->getAttribute('_route')) {
        'invoices.approve' => new AuthorizationContext(
            identity: $identity,
            action: 'invoice.approve',
            resource: ResourceIdentifier::of('invoice', (string) $request->getAttribute('id')),
        ),
        default => null, // this route needs no decision
    },
);
```

| What happens | The middleware |
|---|---|
| the closure returns `null` | lets the request through without asking the authorizer |
| granted | lets it through, with the result in the `authorization_result` attribute |
| denied or abstained, authenticated identity | throws `AccessDeniedException` (PermissionDenied: 403) |
| denied or abstained, anonymous identity | throws `AuthenticationRequiredException` (Unauthenticated: 401) |
| no identity on the request | throws `IdentityMissingException` (Configuration: 500): authentication runs first |

It writes no response: the error boundary of the pipeline (kariricode/http
`ProblemDetailsMiddleware`, kariricode/rest-api `RestProblemMiddleware`)
turns the exceptions into RFC 9457 problem details, the 401 with the
`WWW-Authenticate` challenge it is configured with.

**Decide by the route, not by the path.** Name the middleware on the routes it
guards, or pipe it into kariricode/http's `RouterRequestHandler`: it then runs
after the match and reads `_route` and the route parameters, as above. A path
has other spellings, and a closure that compares paths can miss one that the
router still serves: `/invoices/7/` under its `Normalize` policy, or
`//invoices/7` up to kariricode/router 6.0.1.

`null` lets the request through, so keep it for what is public:

- On a route that names the middleware, let `default` return a context for an
  action that no policy grants: a guarded route the closure forgot is then
  refused.
- In the Authorization slot no route is matched yet, and the closure has only
  the method and the path. Use the slot for a rule that holds for every
  request, such as "no anonymous caller". If it must read the path, list the
  public paths and refuse the rest, never the other way round.

## Configuration

```php
use KaririCode\Authorization\Configuration\AuthorizerConfiguration;
use KaririCode\Authorization\Enum\AccessStrategy;

$configuration = new AuthorizerConfiguration(
    strategy: AccessStrategy::DenyOverrides, // default
    bypassRole: null,                        // default: bypass disabled
);
```

Enable the bypass only with a role name tenants cannot create or assign (ADR-006). It never applies to anonymous identities, and every bypass is audited through `recordBypass()` and published as `AccessBypassed`.

## Limits

- A policy that should only restrict must return Deny: Abstain lets RBAC or ACL grant ([ADR-001](docs/adr/ADR-001-multi-layer-pipeline.md)).
- ABAC facts such as the owner id and the tenant are not read from the entity: callers pass them as trusted attributes ([ADR-003](docs/adr/ADR-003-resource-owner-contract.md)).
- Audit is fail-closed: while the audit sink is down, authorization fails, so the sink should be local and fast ([ADR-005](docs/adr/ADR-005-fail-closed-audit.md)).
- Events hold the identity object: a subscriber that serializes events chooses what to export ([ADR-004](docs/adr/ADR-004-audit-trail.md)).

## Architecture

| Directory | Files | Role |
|---|---|---|
| `Contract/` | 8 | Authorizer, Policy, PolicyProvider, PermissionLoader, AclLoader, RoleLoader, AuthorizationAuditLogger, ResourceOwner |
| `Core/` | 4 | LayeredAuthorizer, FallbackLayers, PolicyRegistry, RoleHierarchy |
| `Core/Policy/` | 4 | AbstractPolicy, CompositePolicy, AlwaysGrantPolicy, AlwaysDenyPolicy |
| `ValueObject/` | 7 | AuthorizationContext, AuthorizationResult, ResourceIdentifier, Permission, Role, AclEntry, PolicyDescriptor |
| `Configuration/` | 1 | AuthorizerConfiguration |
| `Enum/` | 3 | Decision, AccessStrategy, Effect |
| `Event/` | 4 | AuthorizationDecided, AccessGranted, AccessDenied, AccessBypassed |
| `Exception/` | 9 | `AzCode` + eight exceptions on the kariricode/exception bases, one contract family each |
| `Integration/` | 4 | LoggingBridge, EventDispatcherBridge, CompositeAuthorizationAuditLogger, CacheBridge |
| `Integration/Http/` | 1 | AuthorizationMiddleware (the PSR-15 edge) |
| `Attribute/` | 5 | RequiresPermission, RequiresRole, RequiresScope, RequiresPolicy, RequirementList |

50 source files, 148 tests. Decisions: `docs/adr/ADR-001` … `ADR-012`. Specification: `docs/spec/SPEC-001-authorization-engine.md`. Threat model: `docs/security/THREAT-MODEL.md`. Gate results: `docs/quality/QD-V480-COMPLIANCE.md`. Rules for contributors: [CONTRIBUTING.md](CONTRIBUTING.md); security policy: [SECURITY.md](SECURITY.md).

Quality gate (KaririCode Specification 4.8.1 §29.1, toolchain in ADR-009):

```bash
composer install           # the runtime, from composer.lock
kcode init                 # the toolchain pinned in devkit.php, into .kcode/
composer check             # cs-check, phpstan (max), psalm (1), complexity, the three suites, mutation (needs pcov or Xdebug)
composer security          # validate, audit of both locks, secret scan, fail-closed suite
composer perf-cachegrind   # instruction lanes of a policy decision and of the RBAC fallback (needs Valgrind)
composer sbom              # CycloneDX 1.5 SBOM from composer.lock
```

An application checks a permission for the requests it serves, so `composer
perf-cachegrind` keeps the speed of `can()`: it counts the instructions of the
lanes in [tools/quality](tools/quality), with OPcache and with the JIT, and
fails when one grows more than 1% over the baseline committed in
`tools/quality/devkit-instructions.json` (§13.4). With Devkit 1.14.0, run it
with `opcache.file_update_protection=0` in a file of `PHP_INI_SCAN_DIR`, or
the first lane can count about 240,000 instructions more
([ADR-011](docs/adr/ADR-011-specification-4-8-1.md)).

## Ecosystem

```
kariricode/authenticator ──implements──▶ Contract\Security\Identity ◀──types against── kariricode/authorization
                                                    ▲                                            │
                         ContextStorage::find(Identity::class)  (edge)              closures ──▶ logging · events · cache
```

The authorizer takes the identity as a parameter. On HTTP, `AuthorizationMiddleware` reads it from the request and throws the denial families, which the error boundary encodes; another edge (grpc, a console command) reads it from `ContextStorage` or its request and maps the result or the same exceptions to its transport (Specification ADR-001).

## Errors

| Codes | Exception | Contract family | HTTP |
|---|---|---|---|
| 7310–7311 | `PolicyNotFoundException` | Configuration | 500 |
| 7320 | `UnresolvableResourceException` | NotFound | 404 |
| 7330 | `AuditFailedException` | Runtime | 503 |
| 7340–7341 | `InvalidContextException` (empty action, malformed resource reference) | Validation | 422 |
| 7350–7360 | `InvalidConfigurationException` (bypass role, policy names, role hierarchy, requirement lists…) | Configuration | 500 |
| 7370 | `AccessDeniedException` (the HTTP edge refused an authenticated identity) | PermissionDenied | 403 |
| 7371 | `AuthenticationRequiredException` (the HTTP edge refused an anonymous caller) | Unauthenticated | 401 |
| 7372 | `IdentityMissingException` (no identity on the request at the HTTP edge) | Configuration | 500 |

The authorizer returns denials as `AuthorizationResult`; only the HTTP edge turns them into the PermissionDenied and Unauthenticated families, so the error boundary encodes them like any other failure (ADR-012). Exceptions come from named factories, extend the kariricode/exception base of one kariricode/contract family, carry an `AzCode` case in `$errorCode` (block 7300–7499, prefix AZ, as CODE-BLOCKS.md of kariricode/exception registers it) and start their message with `[AZ_73xx]`; messages never echo request data (Spec V4.3.3 E-047, ADR-010). `$reason` on a result is for the audit log only (ASVS 5.0 16.5.1). The full table is in SPEC-001 §6.

## Conformance

This revision declares KaririCode Specification 4.8.1, ARFA 1.3 level 1 and ASVS 5.0 level 2 (`composer.json`, `extra.kariricode`). Its quality record, measured on the CI run of the revision, is [QD-V480-COMPLIANCE](docs/quality/QD-V480-COMPLIANCE.md); the records of earlier versions stay in [docs/quality](docs/quality).

| Standard | Declared in `composer.json` |
|---|---|
| KaririCode Specification | 4.8.1 |
| ARFA | 1.3, level 1 |
| OWASP ASVS | 5.0, level 2 |
| Error codes | AZ 7300–7499 |

The ASVS 5.0 requirements, one by one, with the tests behind them:
[SECURITY.md](SECURITY.md#asvs-50-requirement-map).

## Compatibility

The 49 public types tagged `@api` are covered: within 5.x, a release does not remove or rename a type, a public method, a public property, a constant or an enum case, and does not change a signature in a way that breaks a caller (KaririCode Specification 4.8.1 §32.3). A member to be removed is deprecated first, in a minor release, with its replacement named in its `@deprecated` tag, and goes in the next major. The 1 types tagged `@internal` are implementation: other packages do not use them, and they may change in any release. Message texts, performance and cache or serialized formats are not part of the promise.

## Development

The tools come from
[KaririCode Devkit](https://github.com/KaririCode-PHP/devkit) (`kcode`); nothing
is in `require-dev`.

```bash
composer install   # the runtime dependencies
kcode init         # the toolchain pinned in devkit.php, into .kcode/
composer check     # every gate: style, static analysis, complexity, tests, mutation
composer test      # the test suites
composer mutation  # mutation testing
composer security  # Composer audit and the secret scan
composer sbom      # CycloneDX SBOM
```

## Documentation

- [SPEC-001 — Authorization Engine](docs/spec/SPEC-001-authorization-engine.md)
- [Architecture decision records](docs/adr) (12)
- [QD-V480-COMPLIANCE: kariricode/authorization](docs/quality/QD-V480-COMPLIANCE.md)
- [QD-V460-COMPLIANCE: kariricode/authorization](docs/quality/QD-V460-COMPLIANCE.md)
- [QD-V433 — Quality Compliance Report](docs/quality/QD-V433-COMPLIANCE.md)

## Security

Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes;
please do not open a public issue.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the setup and the code rules.
Questions and bug reports go to
[GitHub issues](https://github.com/KaririCode-PHP/authorization/issues); pull
requests must pass `composer check`.

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](https://github.com/KaririCode-PHP/devkit/blob/main/LICENSE) © Walmir Silva / KaririCode Framework
