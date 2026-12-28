<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Contract;

use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\PolicyDescriptor;

// ── PolicyProvider Contract ──────────────────────────────────────────

/**
 * Source of the policies that govern a context, and of named policies for
 * #[RequiresPolicy] dispatch.
 *
 * Preconditions: resolveForContext() returns only applicable policies, the
 * type-specific ones before the global ones (relevant for FirstApplicable);
 * findByName() returns null for an unknown name (E-036).
 *
 * Thread-safety: implementations are immutable after bootstrap
 * (PolicyRegistry returns new instances).
 *
 * Side effects: resolveForContext() calls Policy::appliesTo() on candidates.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Core\Policy\AlwaysGrantPolicy;
 * use KaririCode\Authorization\Core\PolicyRegistry;
 *
 * $provider = new PolicyRegistry()->withTypePolicy('status-page', new AlwaysGrantPolicy());
 *
 * assert($provider->findByName('AlwaysGrantPolicy') instanceof AlwaysGrantPolicy);
 * assert($provider->findByName('InvoicePolicy') === null);
 * assert($provider->descriptors()[0]->resourceType === 'status-page');
 * ```
 *
 * References: Spec V4.3.3 §9.3 (E-036); ADR-001.
 *
 * @since 4.0.0
 *
 * @api
 */
interface PolicyProvider
{
    /**
     * Resolve all policies applicable to the given context.
     *
     * Multiple policies may be applicable to a single context.
     * `LayeredAuthorizer` applies the `AccessStrategy` combining
     * algorithm to merge their results.
     *
     * @param AuthorizationContext $context The authorization context
     *
     * @return list<Policy> Applicable policies in evaluation order (most specific first)
     */
    public function resolveForContext(AuthorizationContext $context): array;

    /**
     * Retrieve a policy by its canonical name.
     *
     * @param string $policyName The policy's `policyName()` string
     *
     * @return Policy|null The policy if registered, null otherwise
     */
    public function findByName(string $policyName): ?Policy;

    /**
     * All registered policy descriptors (for admin UI and introspection).
     *
     * @return list<PolicyDescriptor>
     */
    public function descriptors(): array;
}
