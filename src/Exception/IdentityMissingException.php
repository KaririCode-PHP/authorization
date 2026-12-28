<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Exception;

use KaririCode\Exception\ConfigurationException;

// ── Identity Missing (7372) ──────────────────────────────────────────

/**
 * The request reached the authorization edge without an identity: the
 * authentication middleware did not run before it, or put the identity
 * under another attribute. Family Configuration (HTTP 500): the application
 * fixes the order of its middleware; no request is guessed at.
 *
 * Preconditions: code 7372; the message is fixed, and the attribute the edge
 * reads, a setting of the application, stays in $attribute (E-073).
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Exception\AzCode;
 * use KaririCode\Authorization\Exception\IdentityMissingException;
 *
 * $attributes = [];   // authentication did not run
 *
 * try {
 *     $attributes['identity'] ?? throw IdentityMissingException::notOnRequest('identity');
 * } catch (IdentityMissingException $refused) {
 *     assert($refused->errorCode === AzCode::IdentityMissing && $refused->attribute === 'identity');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: Spec V4.8.1 §8.4, §8.5 (fail fast); OWASP ASVS 5.0 8.3.1;
 * ADR-012.
 *
 * @since 5.2.0
 *
 * @api
 */
final class IdentityMissingException extends ConfigurationException
{
    private function __construct(public readonly string $attribute)
    {
        parent::__construct(errorCode: AzCode::IdentityMissing, message: 'No identity is on the request: the authentication middleware runs before the authorization edge.');
    }

    public static function notOnRequest(string $attribute): self
    {
        return new self($attribute);
    }
}
