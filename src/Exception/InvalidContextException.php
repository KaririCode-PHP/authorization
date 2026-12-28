<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Exception;

use KaririCode\Exception\ValidationException;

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
 * ```php
 * use KaririCode\Authorization\Exception\AzCode;
 * use KaririCode\Authorization\Exception\InvalidContextException;
 * use KaririCode\Authorization\ValueObject\ResourceIdentifier;
 *
 * try {
 *     ResourceIdentifier::parse('#42');
 * } catch (InvalidContextException $refused) {
 *     assert($refused->errorCode === AzCode::MalformedResource);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: Spec V4.3.3 §8.4, E-047; RFC 9110 §15.5.21.
 *
 * @since 4.0.0
 *
 * @api
 */
final class InvalidContextException extends ValidationException
{
    private function __construct(AzCode $code, string $message)
    {
        parent::__construct(errorCode: $code, message: $message);
    }

    public static function emptyAction(): self
    {
        return new self(AzCode::EmptyAction, 'The action of an authorization request must not be empty.');
    }

    public static function malformedResource(): self
    {
        return new self(AzCode::MalformedResource, 'The resource reference is malformed: its type must be non-empty and must not contain "#".');
    }
}
