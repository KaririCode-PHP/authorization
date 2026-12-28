<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Exception;

use KaririCode\Exception\NotFoundException;

// ── Unresolvable Resource (7320–7329) ────────────────────────────────

/**
 * The resource a policy must inspect could not be loaded, so no decision is
 * possible. Family NotFound (HTTP 404); an edge that hides resource existence
 * answers 404 for denials as well.
 *
 * Preconditions: code 7320; the message is generic because identifiers may
 * carry personal data and messages reach logs (E-047) — the identifier stays
 * in $resourceType and $resourceId for structured, redactable fields.
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Exception\AzCode;
 * use KaririCode\Authorization\Exception\UnresolvableResourceException;
 *
 * $posts = ['41' => 'Release notes'];
 *
 * try {
 *     $posts['42'] ?? throw UnresolvableResourceException::notFound('post', '42');
 * } catch (UnresolvableResourceException $refused) {
 *     assert($refused->errorCode === AzCode::UnresolvableResource && $refused->resourceId === '42');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: Spec V4.3.3 §8.4, E-047.
 *
 * @since 4.0.0
 *
 * @api
 */
final class UnresolvableResourceException extends NotFoundException
{
    private function __construct(
        public readonly string $resourceType,
        public readonly string $resourceId,
    ) {
        parent::__construct(errorCode: AzCode::UnresolvableResource, message: 'Resource could not be resolved.');
    }

    public static function notFound(string $resourceType, string $resourceId): self
    {
        return new self($resourceType, $resourceId);
    }
}
