<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Exception;

use KaririCode\Exception\PermissionDeniedException;

// ── Access Denied (7370) ─────────────────────────────────────────────

/**
 * An authenticated identity asked for something the authorizer did not
 * grant, at the edge that guards a request. Family PermissionDenied (HTTP
 * 403); the caller reads a generic text, never why it was refused.
 *
 * Preconditions: code 7370; the message is generic, and the action the
 * application named stays in $action for structured logs (E-047).
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Exception\AccessDeniedException;
 * use KaririCode\Authorization\Exception\AzCode;
 *
 * $granted = false;
 *
 * try {
 *     $granted || throw AccessDeniedException::forAction('invoice.approve');
 * } catch (AccessDeniedException $refused) {
 *     assert($refused->errorCode === AzCode::AccessDenied && $refused->action === 'invoice.approve');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: Spec V4.8.1 §8.4, E-047; RFC 9110 §15.5.4; OWASP ASVS 5.0
 * 8.2.1; ADR-012.
 *
 * @since 5.2.0
 *
 * @api
 */
final class AccessDeniedException extends PermissionDeniedException
{
    private function __construct(public readonly string $action)
    {
        parent::__construct(errorCode: AzCode::AccessDenied, message: 'The identity may not make this request.');
    }

    public static function forAction(string $action): self
    {
        return new self($action);
    }
}
