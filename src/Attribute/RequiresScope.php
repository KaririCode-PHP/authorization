<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Attribute;

use KaririCode\Authorization\Exception\InvalidConfigurationException;

// ── Requires Scope Attribute ─────────────────────────────────────────
// Metadata only — enforced by the host's authorization middleware.

/**
 * Declares the OAuth scope(s) a handler requires from the caller's access
 * token; every listed scope is required (Identity::hasAllScopes()). It is
 * metadata: nothing in this package reads it, so it protects nothing until a
 * middleware of your application checks it.
 *
 * Scopes are delegated authorization — what the client may do on the
 * user's behalf — and act as a ceiling: combine with #[RequiresPermission]
 * so access needs both the token's scope and the user's permission.
 *
 * Preconditions: at least one non-empty scope (7357 otherwise).
 *
 * Thread-safety: immutable attribute value.
 *
 * Side effects: none; read through reflection by the host's middleware.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Attribute\RequiresScope;
 *
 * class InvoiceController
 * {
 *     #[RequiresScope('orders:write')]
 *     public function cancel(): void {}
 * }
 *
 * $method = new ReflectionMethod(InvoiceController::class, 'cancel');
 * $required = $method->getAttributes(RequiresScope::class)[0]->newInstance();
 *
 * assert($required->scopes === ['orders:write']);
 * ```
 *
 * References: OWASP ASVS 5.0 10.3.2; RFC 6749 §3.3; RFC 9068.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9068
 *
 * @since 4.0.0
 *
 * @api
 */
#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD)]
final readonly class RequiresScope
{
    /** @var list<string> */
    public array $scopes;

    /**
     * @param string|list<string> $scopes Scope name(s), all required
     *
     * @throws InvalidConfigurationException On an empty set or an empty name
     */
    public function __construct(string|array $scopes)
    {
        $this->scopes = RequirementList::from($scopes, 'RequiresScope');
    }
}
