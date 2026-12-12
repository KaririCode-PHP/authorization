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
 *     public function evaluate(AuthorizationContext $context): AuthorizationResult
 *     {
 *         return $context->attribute('resourceTenantId') === $context->identity->claim('tenant_id')
 *             ? AuthorizationResult::abstain(policyName: $this->policyName())
 *             : AuthorizationResult::denied(reason: 'Cross-tenant access.', policyName: $this->policyName());
 *     }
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
