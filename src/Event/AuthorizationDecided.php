<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Event;

use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

// ── AuthorizationDecided Event ───────────────────────────────────────

/**
 * Emitted once for every authorization decision — granted, denied or
 * bypassed — the complete stream for metrics and SIEM.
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
 *     $dispatcher->listen(AuthorizationDecided::class, static fn(AuthorizationDecided $e) => $counter->increment(['decision' => $e->result->decision->name]));
 *
 * References: OWASP ASVS 5.0 16.3.2; ARFA 1.3 P5; ADR-004.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class AuthorizationDecided
{
    public function __construct(
        public AuthorizationContext $context,
        public AuthorizationResult $result,
    ) {}
}
