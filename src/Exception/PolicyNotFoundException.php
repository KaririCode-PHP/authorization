<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Exception;

use KaririCode\Exception\ConfigurationException as ConfigurationFailure;

// ── Policy Not Found (7310–7319) ─────────────────────────────────────

/**
 * A policy was requested by type or name but never registered, for example
 * #[RequiresPolicy('X')] with no policy "X". Family Configuration (HTTP
 * 500): a server fault, never a grant and never a client 404.
 *
 * Preconditions: codes 7310 (by resource type) and 7311 (by name); the
 * message states the rule, and the type or name looked up is typed data
 * (Specification 4.8.1 §8.4, E-047; ADR-011).
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Core\PolicyRegistry;
 * use KaririCode\Authorization\Exception\PolicyNotFoundException;
 *
 * $registry = new PolicyRegistry();
 *
 * try {
 *     $registry->findByName('InvoicePolicy')
 *         ?? throw PolicyNotFoundException::byName('InvoicePolicy');
 * } catch (PolicyNotFoundException $refused) {
 *     assert($refused->policyName === 'InvoicePolicy');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: Spec V4.3.3 §8.4, §9.3 (E-036).
 *
 * @since 4.0.0
 *
 * @api
 */
final class PolicyNotFoundException extends ConfigurationFailure
{
    /** The resource type no policy is registered for. */
    public private(set) ?string $resourceType = null;

    /** The policy name that is not registered. */
    public private(set) ?string $policyName = null;

    private function __construct(AzCode $code, string $message)
    {
        parent::__construct(errorCode: $code, message: $message);
    }

    public static function forResourceType(string $resourceType): self
    {
        $missing               = new self(AzCode::PolicyNotFoundForResourceType, 'No policy is registered for the resource type.');
        $missing->resourceType = $resourceType;

        return $missing;
    }

    public static function byName(string $policyName): self
    {
        $missing             = new self(AzCode::PolicyNotFoundByName, 'The requested policy is not registered.');
        $missing->policyName = $policyName;

        return $missing;
    }
}
