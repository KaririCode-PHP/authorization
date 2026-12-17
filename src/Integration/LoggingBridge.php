<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Integration;

use KaririCode\Authorization\Contract\AuthorizationAuditLogger;
use KaririCode\Authorization\Enum\Decision;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

// ── Logging Bridge ───────────────────────────────────────────────────
// Closure-injected adapter to KaririCode\Logging (or PSR-3).

/**
 * Writes the audit trail as structured log records: denials and bypasses at
 * WARNING, grants and abstentions at INFO.
 *
 * Each record carries who / what / where / when with an offset-qualified
 * timestamp: event.type, actor.id (the identity's subject), actor.anonymous,
 * actor.tenant_id (the configured claim), authz.action, authz.resource_type,
 * authz.resource_id, authz.decision, authz.policy, authz.reason,
 * correlation.id, timestamp and, for bypasses, authz.bypass_role.
 *
 * Preconditions: info and warning are PSR-3 style callables; authz.reason is
 * internal — keep these logs away from end users (OWASP ASVS 5.0 16.4.2).
 *
 * Thread-safety: immutable; safe to share.
 *
 * Side effects: calls the injected logging callables.
 *
 * Example:
 *
 *     $logging = new LoggingBridge(info: $logger->info(...), warning: $logger->warning(...), tenantClaim: 'tid');
 *
 * References: OWASP ASVS 5.0 16.2.1, 16.2.2; Spec V4.3.3 §23.7; ADR-004.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class LoggingBridge implements AuthorizationAuditLogger
{
    private \Closure $info;

    private \Closure $warning;

    /**
     * @param callable(string, array<string, mixed>): mixed $info
     * @param callable(string, array<string, mixed>): mixed $warning
     * @param string                                         $tenantClaim Claim holding the tenant id
     */
    public function __construct(callable $info, callable $warning, private string $tenantClaim = 'tenant_id')
    {
        $this->info    = $info(...);
        $this->warning = $warning(...);
    }

    #[\Override]
    public function recordDecision(AuthorizationContext $context, AuthorizationResult $result): void
    {
        [$channel, $message] = match ($result->decision) {
            Decision::Denied  => [$this->warning, 'Authorization denied'],
            Decision::Granted => [$this->info, 'Authorization granted'],
            Decision::Abstain => [$this->info, 'Authorization abstained'],
        };

        $channel($message, ['event.type' => 'authz.decision', ...$this->fields($context, $result)]);
    }

    #[\Override]
    public function recordBypass(
        AuthorizationContext $context,
        AuthorizationResult $result,
        string $bypassRole,
    ): void {
        ($this->warning)('Authorization bypassed by privileged role', [
            'event.type' => 'authz.bypass',
            ...$this->fields($context, $result),
            'authz.bypass_role' => $bypassRole,
        ]);
    }

    /**
     * @return array<string, bool|string|null>
     */
    private function fields(AuthorizationContext $context, AuthorizationResult $result): array
    {
        return [
            'actor.id'            => $context->identity->subject,
            'actor.anonymous'     => $context->identity->isAnonymous(),
            'actor.tenant_id'     => $this->tenant($context),
            'authz.action'        => $context->action,
            'authz.resource_type' => $context->resource->type ?? '',
            'authz.resource_id'   => $context->resource->id ?? '',
            'authz.decision'      => $result->decision->name,
            'authz.policy'        => $result->policyName,
            'authz.reason'        => $result->reason,
            'correlation.id'      => $context->correlationId,
            'timestamp'           => $result->evaluatedAt->format(\DATE_ATOM),
        ];
    }

    private function tenant(AuthorizationContext $context): string
    {
        return self::text($context->identity->claim($this->tenantClaim));
    }

    /** A claim is untyped by contract; only a string is logged. */
    private static function text(mixed $claim): string
    {
        return \is_string($claim) ? $claim : '';
    }
}
