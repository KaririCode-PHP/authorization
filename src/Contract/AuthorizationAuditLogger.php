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
 * document that choice. recordBypass() is called with named arguments, so an
 * implementation keeps the parameter names of this interface; with another
 * name, PHP throws an Error and no bypass is granted.
 *
 * Thread-safety: implementations must be safe to share across requests.
 *
 * Side effects: writes to logs, event buses or storage.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Contract\AuthorizationAuditLogger;
 * use KaririCode\Authorization\Core\LayeredAuthorizer;
 * use KaririCode\Authorization\Core\PolicyRegistry;
 * use KaririCode\Authorization\ValueObject\AuthorizationContext;
 * use KaririCode\Authorization\ValueObject\AuthorizationResult;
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
 * $audit = new class implements AuthorizationAuditLogger {
 *     public array $trail = [];
 *
 *     public function recordDecision(AuthorizationContext $context, AuthorizationResult $result): void
 *     {
 *         $this->trail[] = $context->action . ' ' . $result->decision->name;
 *     }
 *
 *     public function recordBypass(
 *         AuthorizationContext $context,
 *         AuthorizationResult $result,
 *         string $bypassRole,
 *     ): void {}
 * };
 * (new LayeredAuthorizer(new PolicyRegistry(), $audit))->can($identity, 'invoice.approve');
 *
 * assert($audit->trail === ['invoice.approve Denied']);
 * ```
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
