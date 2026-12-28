<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Core\Policy;

use KaririCode\Authorization\Contract\Policy;
use KaririCode\Authorization\Enum\AccessStrategy;
use KaririCode\Authorization\Exception\InvalidConfigurationException;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

// ── CompositePolicy ──────────────────────────────────────────────────

/**
 * Combines several policies into one verdict with a combining algorithm.
 *
 * Only applicable delegates vote (XACML NotApplicable); evaluation is lazy and
 * stops as soon as the verdict is fixed; when several delegates share the
 * winning verdict the first in order is returned. Truth table: ADR-002.
 *
 * Preconditions: at least one delegate (InvalidConfigurationException 7353).
 * Standalone callers must treat Abstain as a denial; only the pipeline falls
 * through to RBAC/ACL.
 *
 * Thread-safety: immutable and stateless.
 *
 * Side effects: none of its own.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Core\Policy\AlwaysDenyPolicy;
 * use KaririCode\Authorization\Core\Policy\AlwaysGrantPolicy;
 * use KaririCode\Authorization\Core\Policy\CompositePolicy;
 * use KaririCode\Authorization\Enum\AccessStrategy;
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
 * $billing = new CompositePolicy(
 *     [new AlwaysGrantPolicy(), new AlwaysDenyPolicy('Export is frozen.')],
 *     AccessStrategy::DenyOverrides,
 *     'BillingExport',
 * );
 * $context = new AuthorizationContext($identity, 'report.export');
 *
 * assert($billing->evaluate($context)->reason === 'Export is frozen.');
 * ```
 *
 * References: OASIS XACML 3.0 Appendix C; ADR-002.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class CompositePolicy implements Policy
{
    /** @var list<Policy> */
    private array $policies;

    /**
     * @param list<Policy> $policies Delegates in priority order
     *
     * @throws InvalidConfigurationException When `$policies` is empty
     */
    public function __construct(
        array $policies,
        private AccessStrategy $strategy = AccessStrategy::DenyOverrides,
        private string $name = 'CompositePolicy',
    ) {
        if ([] === $policies) {
            throw InvalidConfigurationException::emptyComposite();
        }
        $this->policies = $policies;
    }

    #[\Override]
    public function policyName(): string
    {
        return $this->name;
    }

    #[\Override]
    public function appliesTo(AuthorizationContext $context): bool
    {
        return \array_any($this->policies, static fn(Policy $p): bool => $p->appliesTo($context));
    }

    #[\Override]
    public function evaluate(AuthorizationContext $context): AuthorizationResult
    {
        return match ($this->strategy) {
            AccessStrategy::FirstApplicable => $this->firstApplicable($context),
            AccessStrategy::DenyOverrides   => $this->denyOverrides($context),
            AccessStrategy::GrantOverrides  => $this->grantOverrides($context),
            AccessStrategy::AnyOf           => $this->anyOf($context),
            AccessStrategy::AllOf           => $this->allOf($context),
        };
    }

    // ── Combining algorithms ─────────────────────────────────────────────

    /** XACML 3.0 C.8 first-applicable. */
    private function firstApplicable(AuthorizationContext $context): AuthorizationResult
    {
        foreach ($this->verdicts($context) as $verdict) {
            if ($verdict->decision->isTerminal()) {
                return $verdict;
            }
        }

        return $this->abstention($context);
    }

    /** XACML 3.0 C.2 deny-overrides (without Indeterminate). */
    private function denyOverrides(AuthorizationContext $context): AuthorizationResult
    {
        $grant = null;
        foreach ($this->verdicts($context) as $verdict) {
            if ($verdict->isDenied()) {
                return $verdict;
            }
            if ($verdict->isGranted()) {
                $grant ??= $verdict;
            }
        }

        return $grant ?? $this->abstention($context);
    }

    /** XACML 3.0 C.4 permit-overrides (without Indeterminate). */
    private function grantOverrides(AuthorizationContext $context): AuthorizationResult
    {
        $deny = $this->firstDenyUnlessGranted($context);

        return $deny ?? $this->abstention($context);
    }

    /** XACML 3.0 C.6 deny-unless-permit: never abstains. */
    private function anyOf(AuthorizationContext $context): AuthorizationResult
    {
        $deny = $this->firstDenyUnlessGranted($context);

        return $deny ?? AuthorizationResult::denied(
            reason: \sprintf('Composite "%s": no delegate granted (deny-unless-permit).', $this->name),
            policyName: $this->name,
            action: $context->action,
            resourceType: $context->resource->type ?? '',
        );
    }

    /**
     * Unanimous permit: every applicable delegate must grant; an abstention
     * is a missing consent and denies. Nothing applicable: abstain.
     */
    private function allOf(AuthorizationContext $context): AuthorizationResult
    {
        $grant = null;
        foreach ($this->verdicts($context) as $verdict) {
            if ($verdict->isDenied()) {
                return $verdict;
            }
            if (!$verdict->isGranted()) {
                return AuthorizationResult::denied(
                    reason: \sprintf(
                        'Composite "%s": unanimity not reached — "%s" did not grant.',
                        $this->name,
                        $verdict->policyName ?? 'unnamed policy',
                    ),
                    policyName: $this->name,
                    action: $context->action,
                    resourceType: $context->resource->type ?? '',
                );
            }
            $grant ??= $verdict;
        }

        return $grant ?? $this->abstention($context);
    }

    // ── Internal ─────────────────────────────────────────────────────────

    /**
     * The first Grant if any delegate grants; otherwise the first Deny;
     * otherwise null. Shared by permit-overrides and deny-unless-permit.
     */
    private function firstDenyUnlessGranted(AuthorizationContext $context): ?AuthorizationResult
    {
        $deny = null;
        foreach ($this->verdicts($context) as $verdict) {
            if ($verdict->isGranted()) {
                return $verdict;
            }
            if ($verdict->isDenied()) {
                $deny ??= $verdict;
            }
        }

        return $deny;
    }

    /**
     * Lazily evaluate applicable delegates in order.
     *
     * @return \Generator<int, AuthorizationResult>
     */
    private function verdicts(AuthorizationContext $context): \Generator
    {
        foreach ($this->policies as $policy) {
            if ($policy->appliesTo($context)) {
                yield $policy->evaluate($context);
            }
        }
    }

    private function abstention(AuthorizationContext $context): AuthorizationResult
    {
        return AuthorizationResult::abstain(
            policyName: $this->name,
            action: $context->action,
            resourceType: $context->resource->type ?? '',
            reason: \sprintf('Composite "%s": no delegate reached a verdict.', $this->name),
        );
    }
}
