<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Exception;

use KaririCode\Contract\Exception\Validation;

// ── Invalid Context (7340–7349) ──────────────────────────────────────

/**
 * An authorization request was malformed: an empty action or a resource
 * reference whose type is empty or contains "#". Family Validation (HTTP
 * 422): the caller can correct the input.
 *
 * Preconditions: codes 7340 (empty action) and 7341 (malformed resource);
 * the rejected value is never echoed (E-047).
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     catch (InvalidContextException $e) { return $responses->unprocessable(); }
 *
 * References: Spec V4.3.3 §8.4, E-047; RFC 9110 §15.5.21.
 *
 * @since 4.0.0
 */
final class InvalidContextException extends AuthorizationException implements Validation
{
    public const int EMPTY_ACTION       = 7340;
    public const int MALFORMED_RESOURCE = 7341;

    public static function emptyAction(): self
    {
        return new self('The action of an authorization request must not be empty.', self::EMPTY_ACTION);
    }

    public static function malformedResource(): self
    {
        return new self(
            'The resource reference is malformed: its type must be non-empty and must not contain "#".',
            self::MALFORMED_RESOURCE,
        );
    }
}
