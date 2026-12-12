<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Event;

use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

// ── AccessBypassed Event ─────────────────────────────────────────────

/**
 * Emitted only by the role-bypass path, after AccessGranted: privileged
 * activity that skipped every policy. Alert on it.
 *
 * Emission is decided by LayeredAuthorizer itself, so a policy can neither
 * fake nor suppress it.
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
 *     $dispatcher->listen(AccessBypassed::class, static fn(AccessBypassed $e) => $alerts->page('authz bypass', $e->bypassRole));
 *
 * References: OWASP ASVS 5.0 16.3.3; OWASP Logging Vocabulary (authz_admin);
 * ADR-006.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class AccessBypassed
{
    public function __construct(
        public AuthorizationContext $context,
        public AuthorizationResult $result,
        public string $bypassRole,
    ) {}
}
