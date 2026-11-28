<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Exception;

use KaririCode\Contract\Exception\Configuration;

// ── Policy Not Found (7310–7319) ─────────────────────────────────────

/**
 * A policy was requested by type or name but never registered, for example
 * #[RequiresPolicy('X')] with no policy "X". Family Configuration (HTTP
 * 500): a server fault, never a grant and never a client 404.
 *
 * Preconditions: codes 7310 (by resource type) and 7311 (by name); messages
 * name the code-defined identifier, never request data.
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $policy = $registry->findByName($name) ?? throw PolicyNotFoundException::byName($name);
 *
 * References: Spec V4.3.3 §8.4, §9.3 (E-036).
 *
 * @since 4.0.0
 */
final class PolicyNotFoundException extends AuthorizationException implements Configuration
{
    public const int FOR_RESOURCE_TYPE = 7310;
    public const int BY_NAME           = 7311;

    public static function forResourceType(string $resourceType): self
    {
        return new self(\sprintf('No policy registered for resource type "%s".', $resourceType), self::FOR_RESOURCE_TYPE);
    }

    public static function byName(string $policyName): self
    {
        return new self(\sprintf('Policy "%s" is not registered.', $policyName), self::BY_NAME);
    }
}
