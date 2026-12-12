<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Event;

use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

// ── AccessGranted Event ──────────────────────────────────────────────

/**
 * Emitted after AuthorizationDecided when access was granted, including
 * grants issued by the role bypass.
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
 *     $dispatcher->listen(AccessGranted::class, static fn(AccessGranted $e) => $metrics->increment('authz.granted'));
 *
 * References: ARFA 1.3 P5; ADR-004.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class AccessGranted
{
    public function __construct(
        public AuthorizationContext $context,
        public AuthorizationResult $result,
    ) {}
}
