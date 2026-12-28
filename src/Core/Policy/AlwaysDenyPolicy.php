<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Core\Policy;

use KaririCode\Authorization\Contract\Policy;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

// ── AlwaysDeny Policy ────────────────────────────────────────────────

/**
 * Denies unconditionally — a kill switch for a deprecated, disabled or
 * compromised resource type.
 *
 * Preconditions: under DenyOverrides, AllOf and (registered first)
 * FirstApplicable it wins outright and RBAC/ACL are never consulted; under
 * GrantOverrides or AnyOf another policy's grant still wins.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Core\Policy\AlwaysDenyPolicy;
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
 * $retired = new AlwaysDenyPolicy('Legacy reports are retired.');
 * $context = new AuthorizationContext($identity, 'report.export');
 *
 * $result = $retired->evaluate($context);
 * assert($result->isDenied() && $result->reason === 'Legacy reports are retired.');
 * ```
 *
 * References: ADR-002.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class AlwaysDenyPolicy implements Policy
{
    public function __construct(private string $denyReason = 'Access to this resource is disabled.') {}

    #[\Override]
    public function evaluate(AuthorizationContext $context): AuthorizationResult
    {
        return AuthorizationResult::denied(
            reason: $this->denyReason,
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
        return 'AlwaysDenyPolicy';
    }
}
