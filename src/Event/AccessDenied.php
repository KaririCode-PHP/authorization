<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Event;

use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

// ── AccessDenied Event ───────────────────────────────────────────────

/**
 * Emitted after AuthorizationDecided when access was denied — the failed
 * authorization attempt that security monitoring must see.
 *
 * Preconditions: carries the full context and result, so subscribers see
 * identity, action, resource, attributes, correlation id, verdict and
 * deciding policy without a lossy copy; result->reason is internal audit
 * data, never for the requester.
 *
 * Thread-safety: immutable value.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $dispatcher->listen(AccessDenied::class, static fn(AccessDenied $e) => $siem->send('authz_fail', $e->context->identity->subject));
 *
 * References: OWASP ASVS 5.0 16.3.2; OWASP Logging Vocabulary (authz_fail);
 * ADR-004.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class AccessDenied
{
    public function __construct(
        public AuthorizationContext $context,
        public AuthorizationResult $result,
    ) {}
}
