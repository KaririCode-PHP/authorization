<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Contract;

use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;
use KaririCode\Authorization\ValueObject\ResourceIdentifier;
use KaririCode\Contract\Security\Identity;

// ── Authorizer Contract ──────────────────────────────────────────────

/**
 * Entry point of the authorization domain: decides whether an identity may
 * perform an action on a resource.
 *
 * Preconditions: the identity is the caller's Contract\Security\Identity —
 * an anonymous caller is one too. Denial is an AuthorizationResult, never an
 * exception. Invalid input raises InvalidContextException (Validation);
 * failures of policies, loaders or the audit trail propagate, so a caller
 * without a result cannot proceed (OWASP ASVS 5.0 16.5.3). A resource is a
 * ResourceIdentifier, a ResourceOwner or a "type" / "type#id" reference.
 *
 * Thread-safety: implementations are stateless after construction and may be
 * shared across requests and coroutines.
 *
 * Side effects: implementations write the audit trail for every decision.
 *
 * Example:
 *
 *     if (!$authorizer->can($identity, 'invoice.approve', 'invoice#' . $invoiceId)) {
 *         return $responses->forbidden(); // the edge maps a denial (P4)
 *     }
 *
 * References: ARFA 1.3 P4; Spec V4.3.3 §8; ADR-001, ADR-003.
 *
 * @since 4.0.0
 *
 * @api
 */
interface Authorizer
{
    /** Full evaluation of a pre-built context (use for ABAC attributes and correlation ids). */
    public function authorize(AuthorizationContext $context): AuthorizationResult;

    /**
     * @param array<string, mixed> $attributes Supplementary ABAC attributes
     */
    public function can(
        Identity $identity,
        string $action,
        ResourceIdentifier|ResourceOwner|string|null $resource = null,
        array $attributes = [],
    ): bool;

    /**
     * @param array<string, mixed> $attributes Supplementary ABAC attributes
     */
    public function check(
        Identity $identity,
        string $action,
        ResourceIdentifier|ResourceOwner|string|null $resource = null,
        array $attributes = [],
    ): AuthorizationResult;
}
