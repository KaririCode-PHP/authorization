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
 *     $registry = new PolicyRegistry()->withTypePolicy('status-page', new AlwaysGrantPolicy());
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
