# ADR-003 — Resource Identification Without Guessing

| Field | Value |
|---|---|
| Status | Accepted — revised 2026-09-29 |
| Component | kariricode/authorization 4.0 |
| Standards | ARFA 1.3 · Spec V4.3.3 §6 (illegal states unrepresentable), §18, E-040 · OWASP Top 10:2025 A01, A10 |

## Context

`can($identity, $action, $resource)` must turn `$resource` into a `ResourceIdentifier`, whose type selects the policies. The draft accepted `mixed`: objects not implementing `ResourceOwner` fell back to their **class name** as resource type, and unsupported scalars became "no resource". Both fallbacks fail open: passing a `Post` entity that forgot the interface produced type `App\Domain\Post`, the `post` policies silently did not apply, and RBAC could grant `post.delete` on someone else's post.

## Decision

1. The parameter is typed `ResourceIdentifier|ResourceOwner|string|null`. Anything else is a `TypeError` raised by the engine, not a guess.
2. Strings are references: `"post"` (class level) or `"post#42"` (instance), parsed by `ResourceIdentifier::parse()`. `#` is forbidden in types so references round-trip.
3. `ResourceOwner` declares PHP 8.4 interface properties instead of getters (Spec V4.3.3 §18 bans accessors; the same form as `Contract\Security\Identity`):

```php
interface ResourceOwner
{
    public string $resourceType { get; }
    public string $resourceId { get; }
}
```

A readonly entity satisfies it with ordinary readonly properties; a mutable one may use `get` hooks.

## Consequences

### Positive
- The fail-open path is gone; a wrong argument fails at the first test run.
- Resolution lives in the value object (`parse()`, `fromOwner()`), unit-tested in isolation.

### Negative
- Breaking change for callers that passed arbitrary objects or implemented `getResourceType()`/`getResourceId()`.
- ABAC facts (owner id, tenant) are not extracted from the entity; callers pass them as trusted attributes (ASVS 5.0.0 8.3.1).

## References
- OWASP Top 10:2025 A01 Broken Access Control; A10 Mishandling of Exceptional Conditions.
- PHP RFC *Property hooks* (PHP 8.4) — interface properties.
