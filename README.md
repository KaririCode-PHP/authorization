# KaririCode Authorization

[![CI](https://github.com/KaririCode-PHP/authorization/actions/workflows/ci.yml/badge.svg)](https://github.com/KaririCode-PHP/authorization/actions/workflows/ci.yml)
[![Packagist](https://img.shields.io/packagist/v/kariricode/authorization)](https://packagist.org/packages/kariricode/authorization)
[![PHP](https://img.shields.io/badge/PHP-%5E8.4-777BB4)](composer.json)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![ARFA](https://img.shields.io/badge/ARFA-1.3%20level%201-blue)](#conformance)
[![ASVS](https://img.shields.io/badge/ASVS-5.0%20level%202-blue)](SECURITY.md)
[![Spec](https://img.shields.io/badge/Spec-4.11.0-blue)](https://github.com/KaririCode-PHP/specification/releases/tag/v4.11.0)

Policies with XACML-aligned combining algorithms, RBAC, ACL and a fail-closed audit trail.

Knowing who the caller is does not say what the caller may do. "An editor may
edit any post, but only the owner may delete one, and Ana may read this one
file until Friday" mixes three kinds of rule, and mistakes appear where they
meet. This library evaluates them in one fixed order, answers yes or no with
the reason, and records the answer. With it you build ownership checks in an
API, approval rules such as "two persons and under the limit", role-based
back offices, sharing of single documents, and an audit trail of every
decision.

It needs no framework, no database and no running service. You write the
rules as classes and give it the caller's identity; roles and grants come
from your own storage.

## Contents

- [Overview](#overview)
- [Features](#features)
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

Three layers answer in order. *Policies* decide first and may grant, deny or
abstain. Only when they abstain do *roles* (RBAC) and then *grants on one
resource* (ACL) have a say, and those two can only add a grant. When nobody
grants, the answer is no. So a broad role cannot override an ownership rule
that denied.

| You want to … | Use | See |
|---|---|---|
| let only the owner delete a post | a policy that compares the owner with the caller | [Usage](#usage) |
| require that several rules agree before an approval | a composite policy with a combining algorithm | [Combining algorithms](#combining-algorithms) |
| let editors do what viewers do, and more | a permission loader and the role hierarchy | [RBAC, role hierarchy and ACL](#rbac-role-hierarchy-and-acl) |
| share one document with one person until a date | access entries (ACL) with an expiry | [RBAC, role hierarchy and ACL](#rbac-role-hierarchy-and-acl) |
| refuse a request before its handler runs | the PSR-15 middleware | [HTTP edge](#http-edge) |
| know who was refused what, and be alerted | the audit log and the events | [Audit trail and events](#audit-trail-and-events) |
| close a resource type at once, or open a public one | the constant policies | [Features](#features) |

What stays in your application: authenticating the caller, storing roles,
permissions and access entries, and collecting the facts a rule needs, such as
the owner's id. The caller is any `KaririCode\Contract\Security\Identity`;
[kariricode/authenticator](https://github.com/KaririCode-PHP/authenticator)
produces one, and so can a small class of your own.
[kariricode/mcp](https://github.com/KaririCode-PHP/mcp) can ask this
authorizer before it runs a tool.

## Features

| Layer | Answers questions such as | Can | You provide |
|---|---|---|---|
| Policies | is the caller the owner, is the amount under the limit | grant, deny, abstain | a class per rule, for one resource type or for all |
| Roles (RBAC) | may an editor publish | grant | a `PermissionLoader` over your storage |
| Access entries (ACL) | was this document shared with the caller, and is it still | grant | an `AclLoader` over your storage |

- **Decisions.** `can()` answers with a bool, `check()` with the decision, the
  reason and the policy that gave it; `authorize()` also takes a correlation
  id and a fixed instant ([Usage](#usage)).
- **Combining several policies.** Five algorithms decide what happens when
  policies disagree or only some have an opinion, for the whole authorizer or
  for one group of policies ([Combining algorithms](#combining-algorithms)).
- **Policies ready to use.** One that always denies, to shut a resource type
  down, and one that always grants, for public resources and tests
  ([Core/Policy](src/Core/Policy)).
- **Policy catalogue.** An immutable registry finds the policies of a resource
  type, finds one by name, and lists them all
  ([PolicyRegistry](src/Core/PolicyRegistry.php)).
- **Role hierarchy.** Roles inherit from other roles; a cycle is refused when
  the hierarchy is built
  ([RBAC, role hierarchy and ACL](#rbac-role-hierarchy-and-acl)).
- **Building blocks for your storage.** Types for permissions, roles and
  access entries, an interface to load roles by tenant, an allow or deny
  effect for rules kept as data, and a read-through helper for any cache
  ([ValueObject](src/ValueObject), [Contract](src/Contract)).
- **Audit trail.** Every decision goes to a log, to your event dispatcher or
  to several sinks before it is returned; when a sink throws, the decision is
  withheld ([Audit trail and events](#audit-trail-and-events)).
- **HTTP edge.** A PSR-15 middleware that asks the authorizer and turns a
  refusal into a 401 or a 403 exception ([HTTP edge](#http-edge)).
- **Requirements as attributes.** Declare the permission, role, scope or
  policy a method needs. They are metadata: your own middleware reads and
  enforces them ([Declarative attributes](#declarative-attributes)).
- **Super-user role.** Off by default; when you name one, it skips every
  layer and each use is audited as a bypass
  ([Configuration](#configuration)).
- **Typed errors.** One code per failure, each class in one family of
  kariricode/contract ([Errors](#errors)).

## Requirements

- PHP ^8.4
- [kariricode/contract](https://github.com/KaririCode-PHP/contract) ^2.14
- [kariricode/exception](https://github.com/KaririCode-PHP/exception) ^2.1 or ^3.0
- [psr/http-message](https://www.php-fig.org/psr/psr-7/) ^2.0, [psr/http-server-handler and psr/http-server-middleware](https://www.php-fig.org/psr/psr-15/) ^1.0 (interfaces only, for the HTTP edge)

## Installation

```bash
composer require kariricode/authorization
```

## Usage

A policy, an identity and the authorizer, in one file. Only the owner may
delete a post:

```php
<?php

declare(strict_types=1);

require 'vendor/autoload.php';

use KaririCode\Authorization\Core\LayeredAuthorizer;
use KaririCode\Authorization\Core\Policy\AbstractPolicy;
use KaririCode\Authorization\Core\PolicyRegistry;
use KaririCode\Authorization\Integration\LoggingBridge;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;
use KaririCode\Contract\Security\Identity;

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

// The caller. kariricode/authenticator gives you one; any class of yours works.
final class User implements Identity
{
    public array $scopes = [];
    public array $claims = [];

    public function __construct(public string $subject, public array $roles = []) {}

    public function hasRole(string $role): bool
    {
        return in_array($role, $this->roles, true);
    }

    public function hasAnyRole(string ...$roles): bool
    {
        return array_intersect($roles, $this->roles) !== [];
    }

    public function hasScope(string $scope): bool
    {
        return false;
    }

    public function hasAllScopes(string ...$scopes): bool
    {
        return $scopes === [];
    }

    public function claim(string $key, mixed $default = null): mixed
    {
        return $this->claims[$key] ?? $default;
    }

    public function isAnonymous(): bool
    {
        return false;
    }
}

$log = [];
$authorizer = new LayeredAuthorizer(
    policies: new PolicyRegistry()->withTypePolicy('post', new PostPolicy()),
    audit: new LoggingBridge(   // your PSR-3 logger: $logger->info(...), $logger->warning(...)
        info: function (string $message, array $fields) use (&$log): void { $log[] = $message; },
        warning: function (string $message, array $fields) use (&$log): void { $log[] = $message; },
    ),
);

$post = ['authorId' => 'ana'];   // facts your application loaded for post 42

assert($authorizer->can(new User('ana'), 'post.delete', 'post#42', $post));

$refused = $authorizer->check(new User('bob'), 'post.delete', 'post#42', $post);
assert(!$refused->isGranted());
assert($refused->reason === 'Only the owner may delete.');

assert(!$authorizer->can(new User('ana'), 'post.publish', 'post#42', $post));   // nobody grants it
assert($log === ['Authorization granted', 'Authorization denied', 'Authorization denied']);
```

A denial is a result, not an exception. `can()` returns a bool; `check()` returns the full `AuthorizationResult`; `authorize()` takes a prepared `AuthorizationContext` (use it for correlation ids and a fixed evaluation instant). Anonymous callers are identities too (`isAnonymous()`): they get only what a policy or one of your loaders grants.

## Writing policies

Extend `AbstractPolicy`. Return a verdict for the actions you govern and `abstain()` for everything else — an abstention lets RBAC/ACL decide, a denial does not.

`PostPolicy` in [Usage](#usage) is a complete one. A policy may also override `before()`, which runs ahead of the action and returns a verdict or null: the place for a rule that holds for every action of the type.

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
- In your `AclLoader`, keep the parameter names of the interface: the library calls `hasAclPermission()` with named arguments, and PHP throws an `Error` when a name differs.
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
- To write a sink of your own, implement `AuthorizationAuditLogger` and keep the parameter names of the interface: the library calls `recordBypass()` with named arguments, and with another name every bypass fails with `AuditFailedException`. A sink that cannot record must throw.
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

Attributes are metadata; the host's middleware enforces them through `Authorizer` and `Identity`. This package has no such reader, and `AuthorizationMiddleware` does not look at them: until you write one, an attribute protects nothing. `#[RequiresScope]` requires every listed scope from the access token (`hasAllScopes()`): scopes are delegated authorization and act as a ceiling next to the user's permissions (ASVS 5.0 10.3.2). Empty requirement lists are rejected when instantiated — an empty `requireAll` set would pass vacuously.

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

- The `#[Requires…]` attributes are not enforced by this package: a middleware of yours has to read them ([Declarative attributes](#declarative-attributes)).
- There is no storage for roles, permissions or access entries: `PermissionLoader` and `AclLoader` are interfaces you implement, and the authorizer never calls `RoleLoader`, which is there for your own loaders.
- It answers one question at a time. It does not list the resources a caller may see, nor turn a policy into a query filter.
- Under `GrantOverrides` and `AnyOf`, and under `FirstApplicable` when the grant comes first, a policy that denies loses to one that grants; with the bypass role, no policy is asked ([ADR-002](docs/adr/ADR-002-combining-algorithms.md), [ADR-006](docs/adr/ADR-006-opt-in-role-bypass.md)).
- The audit notices a sink that throws. A logger that hides its own write errors leaves decisions without a record, and a policy or loader that throws ends the check before anything is recorded.
- The policies of a resource type run only when the call names a resource of that type: `can($identity, 'post.delete')` without the resource asks no `post` policy, and a role that has the permission is enough. Pass the resource on every call, or register the rule as a global policy.
- `'*'` is not a wildcard in `withTypePolicy()`: register a rule for every type with `withGlobalPolicy()`.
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

[SPEC-001](docs/spec/SPEC-001-authorization-engine.md) describes the pipeline stage by stage.

## Ecosystem

```text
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

This revision declares KaririCode Specification 4.11.0, ARFA 1.3 level 1 and ASVS 5.0 level 2 (`composer.json`, `extra.kariricode`). Its quality record is [QD-V4110-COMPLIANCE](docs/quality/QD-V4110-COMPLIANCE.md).

| Standard | Declared in `composer.json` |
|---|---|
| KaririCode Specification | 4.11.0 |
| ARFA | 1.3, level 1 |
| OWASP ASVS | 5.0, level 2 |
| Error codes | AZ 7300–7499 |

The ASVS 5.0 requirements, one by one, with the tests behind them:
[SECURITY.md](SECURITY.md#asvs-50-requirement-map).

## Compatibility

The 49 public types tagged `@api` are covered: within 5.x, a release does not remove or rename a type, a public method, a public property, a constant or an enum case, and does not change a signature in a way that breaks a caller (KaririCode Specification 4.11.0 §32.3). A member to be removed is deprecated first, in a minor release, with its replacement named in its `@deprecated` tag, and goes in the next major. The type tagged `@internal` is implementation: other packages do not use it, and it may change in any release. Message texts, performance and cache or serialized formats are not part of the promise.

## Development

The commands run on [KaririCode Devkit](https://github.com/KaririCode-PHP/devkit):
install once the `kcode` release that `.github/workflows/ci.yml` pins by
version and SHA-256. Nothing is in `require-dev`.

```bash
composer install           # the runtime, from composer.lock
kcode init                 # the toolchain pinned in devkit.php, into .kcode/
composer check             # cs-check, phpstan (max), psalm (1), complexity, the three suites, mutation (needs pcov or Xdebug)
composer security          # validate, audit of both locks, secret scan, fail-closed suite
composer perf-cachegrind   # instruction lanes of a policy decision and of the RBAC fallback (needs Valgrind)
composer sbom              # CycloneDX 1.5 SBOM from composer.lock
```

An application checks a permission for the requests it serves, so `composer
perf-cachegrind` counts the instructions of `can()` in the lanes of
[tools/quality](tools/quality), with OPcache and with the JIT, and fails when
one grows more than 1% over the committed baseline. Run it with
`opcache.file_update_protection=0` in a file of `PHP_INI_SCAN_DIR`
([ADR-011](docs/adr/ADR-011-specification-4-8-1.md)).

## Documentation

- [SPEC-001 — Authorization Engine](docs/spec/SPEC-001-authorization-engine.md)
- [Architecture decision records](docs/adr) (12)
- [Threat model](docs/security/THREAT-MODEL.md)
- [QD-V4110-COMPLIANCE: kariricode/authorization 5.2.2](docs/quality/QD-V4110-COMPLIANCE.md)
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
