<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Exception;

use KaririCode\Contract\Exception\NotFound;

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
 *     $post = $posts->find($id) ?? throw UnresolvableResourceException::notFound('post', $id);
 *
 * References: Spec V4.3.3 §8.4, E-047.
 *
 * @since 4.0.0
 */
final class UnresolvableResourceException extends AuthorizationException implements NotFound
{
    public const int NOT_FOUND = 7320;

    private function __construct(
        public readonly string $resourceType,
        public readonly string $resourceId,
    ) {
        parent::__construct('Resource could not be resolved.', self::NOT_FOUND);
    }

    public static function notFound(string $resourceType, string $resourceId): self
    {
        return new self($resourceType, $resourceId);
    }
}
