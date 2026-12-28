<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Core\Policy;

use KaririCode\Authorization\Contract\Policy;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

// ── AlwaysGrant Policy ───────────────────────────────────────────────

/**
 * Grants unconditionally — for public resource types, test bootstraps and
 * local development.
 *
 * Preconditions: never register it for a protected resource type in
 * production; under DenyOverrides another policy can still deny.
 *
 * Thread-safety: stateless.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Core\Policy\AlwaysGrantPolicy;
 * use KaririCode\Authorization\ValueObject\AuthorizationContext;
 * use KaririCode\Contract\Security\Identity;
 *
 * $identity = new class implements Identity {
 *     public string $subject = 'user-7';
 *     public array $roles = ['editor'], $scopes = [], $claims = [];
 *     public function hasRole(string $role): bool { return in_array($role, $this->roles, true); }
 *     public function hasScope(string $scope): bool { return false; }
 *     public function hasAnyRole(string ...$r): bool
 *     {
 *         return array_intersect($r, $this->roles) !== [];
 *     }
 *     public function hasAllScopes(string ...$scopes): bool { return $scopes === []; }
 *     public function claim(string $k, mixed $or = null): mixed { return $this->claims[$k] ?? $or; }
 *     public function isAnonymous(): bool { return false; }
 * };
 * $public = new AlwaysGrantPolicy();
 * $context = new AuthorizationContext($identity, 'report.export');
 *
 * assert($public->appliesTo($context) && $public->evaluate($context)->isGranted());
 * ```
 *
 * References: ADR-002.
 *
 * @since 4.0.0
 *
 * @api
 */
final class AlwaysGrantPolicy implements Policy
{
    #[\Override]
    public function evaluate(AuthorizationContext $context): AuthorizationResult
    {
        return AuthorizationResult::granted(
            reason: 'Access unconditionally granted.',
            policyName: $this->policyName(),
            action: $context->action,
            resourceType: $context->resource->type ?? '',
        );
    }

    #[\Override]
    public function appliesTo(AuthorizationContext $context): bool
    {
        return true;
    }

    #[\Override]
    public function policyName(): string
    {
        return 'AlwaysGrantPolicy';
    }
}
