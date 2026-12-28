<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Authentication Required (7371) ───────────────────────────────────

/**
 * An anonymous caller asked for something the authorizer did not grant:
 * proving who it is may change the answer, so the edge asks for
 * credentials instead of refusing. Family Unauthenticated (HTTP 401, with
 * the challenge the error boundary is configured with).
 *
 * Preconditions: code 7371; the message is generic, and the action the
 * application named stays in $action for structured logs (E-047).
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Exception\AuthenticationRequiredException;
 * use KaririCode\Authorization\Exception\AzCode;
 *
 * $signedIn = false;
 *
 * try {
 *     $signedIn || throw AuthenticationRequiredException::forAction('invoice.approve');
 * } catch (AuthenticationRequiredException $refused) {
 *     assert($refused->errorCode === AzCode::AuthenticationRequired);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: Spec V4.8.1 §8.4, E-047; RFC 9110 §15.5.2; ADR-012.
 *
 * @since 5.2.0
 *
 * @api
 */
final class AuthenticationRequiredException extends UnauthenticatedException
{
    private function __construct(public readonly string $action)
    {
        parent::__construct(errorCode: AzCode::AuthenticationRequired, message: 'The request needs an authenticated identity.');
    }

    public static function forAction(string $action): self
    {
        return new self($action);
    }
}
