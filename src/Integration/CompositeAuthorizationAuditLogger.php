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
 * ```php
 * use KaririCode\Authorization\Core\LayeredAuthorizer;
 * use KaririCode\Authorization\Core\PolicyRegistry;
 * use KaririCode\Authorization\Integration\CompositeAuthorizationAuditLogger;
 * use KaririCode\Authorization\Integration\LoggingBridge;
 * use KaririCode\Contract\Security\Identity;
 *
 * $identity = new class implements Identity {
 *     public string $subject = 'user-7';
 *     public array $roles = ['editor'], $scopes = [], $claims = [];
 *     public function hasRole(string $role): bool { return in_array($role, $this->roles, true); }
 *     public function hasScope(string $scope): bool { return false; }
 *     public function hasAnyRole(string ...$r): bool
 *     {
 *         return array_intersect($r, $this->roles) !== [];
 *     }
 *     public function hasAllScopes(string ...$scopes): bool { return $scopes === []; }
 *     public function claim(string $k, mixed $or = null): mixed { return $this->claims[$k] ?? $or; }
 *     public function isAnonymous(): bool { return false; }
 * };
 * $lines = [];
 * $log = function (string $message) use (&$lines): void {
 *     $lines[] = $message;
 * };
 * $audit = new CompositeAuthorizationAuditLogger(
 *     new LoggingBridge(info: $log, warning: $log),
 *     new LoggingBridge(info: $log, warning: $log),
 * );
 * (new LayeredAuthorizer(new PolicyRegistry(), $audit))->can($identity, 'invoice.approve');
 *
 * assert($lines === ['Authorization denied', 'Authorization denied']);
 * ```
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
