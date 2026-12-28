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
 * ```php
 * use KaririCode\Authorization\Event\AccessBypassed;
 * use KaririCode\Authorization\Integration\EventDispatcherBridge;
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
 * $seen = [];
 * $bridge = new EventDispatcherBridge(function (object $event) use (&$seen): void {
 *     $seen[$event::class] = $event;
 * });
 * $context = new AuthorizationContext($identity, 'invoice.approve');
 *
 * $bridge->recordBypass(
 *     $context,
 *     AuthorizationResult::bypassGranted('platform-root'),
 *     'platform-root',
 * );
 *
 * assert($seen[AccessBypassed::class]->bypassRole === 'platform-root');
 * ```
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
