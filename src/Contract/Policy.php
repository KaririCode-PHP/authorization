<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Contract;

use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

// ── Policy Contract ──────────────────────────────────────────────────

/**
 * A unit of authorization logic that renders a verdict for a context:
 * permit, deny or no opinion (XACML 3.0 Permit, Deny, NotApplicable).
 *
 * Preconditions: appliesTo() is cheap and side-effect free — registries and
 * composites call it before evaluate(), possibly more than once. evaluate()
 * runs only after appliesTo() returned true, but a policy evaluated directly
 * should still abstain outside its scope (AbstractPolicy enforces it).
 * Infrastructure failures propagate; never turn an error into a grant.
 *
 * Thread-safety: instances are shared across requests and coroutines; keep no
 * request state on them (ARFA 1.3 P1).
 *
 * Side effects: none expected; a policy that reads a store does so in
 * evaluate() only.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Contract\Policy;
 * use KaririCode\Authorization\ValueObject\AuthorizationContext;
 * use KaririCode\Authorization\ValueObject\AuthorizationResult;
 * use KaririCode\Contract\Security\Identity;
 *
 * $identity = new class implements Identity {
 *     public string $subject = 'user-7';
 *     public array $roles = ['editor'], $scopes = [], $claims = ['tenant_id' => 'acme'];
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
 * $boundary = new class implements Policy {
 *     public function evaluate(AuthorizationContext $context): AuthorizationResult
 *     {
 *         return $context->attribute('tenant') === $context->identity->claim('tenant_id')
 *             ? AuthorizationResult::abstain(policyName: $this->policyName())
 *             : AuthorizationResult::denied('Cross-tenant access.', $this->policyName());
 *     }
 *
 *     public function appliesTo(AuthorizationContext $context): bool { return true; }
 *     public function policyName(): string { return 'TenantBoundary'; }
 * };
 * $context = new AuthorizationContext($identity, 'invoice.view', attributes: ['tenant' => 'globex']);
 *
 * assert($boundary->evaluate($context)->isDenied());
 * ```
 *
 * References: OASIS XACML 3.0 Appendix C; OWASP Top 10:2025 A10; ADR-002.
 *
 * @since 4.0.0
 *
 * @api
 */
interface Policy
{
    public function evaluate(AuthorizationContext $context): AuthorizationResult;

    public function appliesTo(AuthorizationContext $context): bool;

    /** Unique, stable name — audit attribution and `#[RequiresPolicy]` dispatch key. */
    public function policyName(): string;
}
