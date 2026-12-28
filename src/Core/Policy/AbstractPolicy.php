<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Core\Policy;

use KaririCode\Authorization\Contract\Policy;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

// ── AbstractPolicy ───────────────────────────────────────────────────

/**
 * Extend it to write one access rule of your application, such as "only the
 * owner may delete a post". It abstains outside the policy's scope and
 * offers verdict helpers attributed to the policy.
 *
 * Subclasses implement policyName(), appliesTo() and evaluateAction();
 * evaluate() is final and runs appliesTo, before(), evaluateAction().
 *
 * Preconditions: return abstain() — not a denial — for actions the policy
 * does not govern, so RBAC and ACL stay reachable.
 *
 * Thread-safety: subclasses keep no request state (ARFA 1.3 P1).
 *
 * Side effects: none of its own.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Core\Policy\AbstractPolicy;
 * use KaririCode\Authorization\ValueObject\AuthorizationContext;
 * use KaririCode\Authorization\ValueObject\AuthorizationResult;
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
 * $ownership = new class extends AbstractPolicy {
 *     public function appliesTo(AuthorizationContext $context): bool
 *     {
 *         return $context->action === 'post.delete';
 *     }
 *
 *     public function policyName(): string { return 'PostOwnership'; }
 *
 *     protected function evaluateAction(AuthorizationContext $context): AuthorizationResult
 *     {
 *         return $context->attribute('ownerId') === $context->identity->subject
 *             ? $this->granted('Owner may delete.', $context)
 *             : $this->denied('Only the owner may delete.', $context);
 *     }
 * };
 * $context = new AuthorizationContext($identity, 'post.delete', attributes: ['ownerId' => 'user-7']);
 *
 * assert($ownership->evaluate($context)->isGranted());
 * ```
 *
 * References: Gamma et al., Design Patterns (1994), Template Method; ADR-001.
 *
 * @since 4.0.0
 *
 * @api
 */
abstract class AbstractPolicy implements Policy
{
    #[\Override]
    final public function evaluate(AuthorizationContext $context): AuthorizationResult
    {
        if (!$this->appliesTo($context)) {
            return $this->abstain($context);
        }

        return $this->before($context) ?? $this->evaluateAction($context);
    }

    /**
     * Optional pre-check (feature flags, maintenance windows). Return a
     * verdict to short-circuit, or null to continue to `evaluateAction()`.
     */
    protected function before(AuthorizationContext $context): ?AuthorizationResult
    {
        return null;
    }

    abstract protected function evaluateAction(AuthorizationContext $context): AuthorizationResult;

    final protected function granted(string $reason, AuthorizationContext $context): AuthorizationResult
    {
        return AuthorizationResult::granted(
            reason: $reason,
            policyName: $this->policyName(),
            action: $context->action,
            resourceType: $context->resource->type ?? '',
        );
    }

    final protected function denied(string $reason, AuthorizationContext $context): AuthorizationResult
    {
        return AuthorizationResult::denied(
            reason: $reason,
            policyName: $this->policyName(),
            action: $context->action,
            resourceType: $context->resource->type ?? '',
        );
    }

    final protected function abstain(AuthorizationContext $context): AuthorizationResult
    {
        return AuthorizationResult::abstain(
            policyName: $this->policyName(),
            action: $context->action,
            resourceType: $context->resource->type ?? '',
            reason: \sprintf('Policy "%s" does not govern "%s".', $this->policyName(), $context->action),
        );
    }
}
