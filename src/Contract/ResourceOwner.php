<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Contract;

// ── Resource Owner Contract ──────────────────────────────────────────

/**
 * A domain object that can be passed directly to Authorizer::can() as the
 * protected resource.
 *
 * Declared with PHP 8.4 interface properties instead of accessors (Spec
 * V4.3.3 §18), the same form as Contract\Security\Identity: a readonly class
 * satisfies { get; } with ordinary readonly properties (E-040: no hooks on
 * readonly properties).
 *
 * Preconditions: $resourceType matches the key used with
 * PolicyRegistry::withTypePolicy() and contains no "#"; $resourceId is empty
 * for class-level checks.
 *
 * Thread-safety: implementations should be immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Contract\ResourceOwner;
 * use KaririCode\Authorization\ValueObject\ResourceIdentifier;
 *
 * final readonly class Post implements ResourceOwner
 * {
 *     public string $resourceType;
 *
 *     public function __construct(public string $resourceId)
 *     {
 *         $this->resourceType = 'post';
 *     }
 * }
 *
 * // can() accepts the object itself and reads this reference from it
 * assert(ResourceIdentifier::fromOwner(new Post('42'))->toString() === 'post#42');
 * ```
 *
 * References: PHP RFC "Property hooks"; ADR-003.
 *
 * @see https://wiki.php.net/rfc/property-hooks
 *
 * @since 4.0.0
 *
 * @api
 */
interface ResourceOwner
{
    public string $resourceType { get; }

    public string $resourceId { get; }
}
