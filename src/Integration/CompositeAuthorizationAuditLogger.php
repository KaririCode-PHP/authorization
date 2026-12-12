<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Integration;

use KaririCode\Authorization\Contract\AuthorizationAuditLogger;
use KaririCode\Authorization\Exception\AuditFailedException;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

// ── Composite Authorization Audit Logger ─────────────────────────────

/**
 * Fans one audit record out to several sinks, such as structured logs and
 * an event bus.
 *
 * Preconditions: at least one sink, enforced by the signature. Every sink is
 * attempted even when an earlier one fails, so a partial outage still leaves
 * a partial record; afterwards all failures are raised as one
 * AuditFailedException.
 *
 * Thread-safety: immutable; safe to share.
 *
 * Side effects: forwards each record to every sink.
 *
 * Example:
 *
 *     $audit = new CompositeAuthorizationAuditLogger($loggingBridge, $eventDispatcherBridge);
 *
 * References: OWASP ASVS 5.0 16.3.2; ADR-005.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class CompositeAuthorizationAuditLogger implements AuthorizationAuditLogger
{
    /** @var non-empty-list<AuthorizationAuditLogger> */
    private array $sinks;

    public function __construct(AuthorizationAuditLogger $first, AuthorizationAuditLogger ...$more)
    {
        $this->sinks = [$first, ...\array_values($more)];
    }

    #[\Override]
    public function recordDecision(AuthorizationContext $context, AuthorizationResult $result): void
    {
        $this->fanOut(static fn(AuthorizationAuditLogger $sink) => $sink->recordDecision($context, $result));
    }

    #[\Override]
    public function recordBypass(
        AuthorizationContext $context,
        AuthorizationResult $result,
        string $bypassRole,
    ): void {
        $this->fanOut(static fn(AuthorizationAuditLogger $sink) => $sink->recordBypass(context: $context, result: $result, bypassRole: $bypassRole));
    }

    /**
     * @param \Closure(AuthorizationAuditLogger): void $record
     *
     * @throws AuditFailedException After all sinks were attempted, if any failed
     */
    private function fanOut(\Closure $record): void
    {
        $failures = [];
        foreach ($this->sinks as $sink) {
            try {
                $record($sink);
            } catch (\Throwable $failure) {
                $failures[] = $failure;
            }
        }

        if ([] !== $failures) {
            throw AuditFailedException::fromFailures($failures);
        }
    }
}
