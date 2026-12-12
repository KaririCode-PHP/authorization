<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Contract;

use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

// ── Authorization Audit Logger Contract ──────────────────────────────

/**
 * Sink of the authorization audit trail: every decision is recorded through
 * exactly one call, recordBypass() for the role bypass and recordDecision()
 * for everything else; LayeredAuthorizer chooses which.
 *
 * Preconditions: an implementation that cannot record must throw; the
 * authorizer then withholds the decision (fail closed, ADR-005). A sink that
 * swallows its own errors turns the trail into a best-effort one and must
 * document that choice.
 *
 * Thread-safety: implementations must be safe to share across requests.
 *
 * Side effects: writes to logs, event buses or storage.
 *
 * Example:
 *
 *     $audit = new CompositeAuthorizationAuditLogger($loggingBridge, $eventDispatcherBridge);
 *
 * References: OWASP ASVS 5.0 16.3.2, 16.3.3; ADR-004, ADR-005.
 *
 * @since 4.0.0
 *
 * @api
 */
interface AuthorizationAuditLogger
{
    public function recordDecision(AuthorizationContext $context, AuthorizationResult $result): void;

    public function recordBypass(
        AuthorizationContext $context,
        AuthorizationResult $result,
        string $bypassRole,
    ): void;
}
