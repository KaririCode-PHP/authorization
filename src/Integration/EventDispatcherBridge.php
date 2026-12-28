<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Integration;

use KaririCode\Authorization\Contract\AuthorizationAuditLogger;
use KaririCode\Authorization\Event\AccessBypassed;
use KaririCode\Authorization\Event\AccessDenied;
use KaririCode\Authorization\Event\AccessGranted;
use KaririCode\Authorization\Event\AuthorizationDecided;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

// ── Event Dispatcher Bridge ──────────────────────────────────────────
// Closure-injected adapter to KaririCode\EventDispatcher (or PSR-14).

/**
 * Publishes the audit trail as domain events for metrics, SIEM and
 * analytics subscribers.
 *
 * Emission: always AuthorizationDecided, then AccessGranted or AccessDenied
 * (an Abstain, only possible when called directly, emits nothing more); the
 * bypass path emits AuthorizationDecided, AccessGranted and AccessBypassed.
 *
 * Preconditions: dispatch is a PSR-14 style callable.
 *
 * Thread-safety: immutable; safe to share.
 *
 * Side effects: dispatches events; a listener exception propagates and the
 * authorizer withholds the decision (ADR-005).
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Core\LayeredAuthorizer;
 * use KaririCode\Authorization\Core\PolicyRegistry;
 * use KaririCode\Authorization\Event\AccessDenied;
 * use KaririCode\Authorization\Event\AuthorizationDecided;
 * use KaririCode\Authorization\Integration\EventDispatcherBridge;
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
 * $audit = new EventDispatcherBridge(function (object $event) use (&$seen): void {
 *     $seen[] = $event::class;
 * });
 * (new LayeredAuthorizer(new PolicyRegistry(), $audit))->can($identity, 'invoice.approve');
 *
 * assert($seen === [AuthorizationDecided::class, AccessDenied::class]);
 * ```
 *
 * References: ARFA 1.3 P5; PHP-FIG PSR-14; ADR-004.
 *
 * @see https://www.php-fig.org/psr/psr-14/
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class EventDispatcherBridge implements AuthorizationAuditLogger
{
    private \Closure $dispatch;

    /** @param callable(object): mixed $dispatch */
    public function __construct(callable $dispatch)
    {
        $this->dispatch = $dispatch(...);
    }

    #[\Override]
    public function recordDecision(AuthorizationContext $context, AuthorizationResult $result): void
    {
        ($this->dispatch)(new AuthorizationDecided($context, $result));

        if ($result->isGranted()) {
            ($this->dispatch)(new AccessGranted($context, $result));
        } elseif ($result->isDenied()) {
            ($this->dispatch)(new AccessDenied($context, $result));
        }
    }

    #[\Override]
    public function recordBypass(
        AuthorizationContext $context,
        AuthorizationResult $result,
        string $bypassRole,
    ): void {
        ($this->dispatch)(new AuthorizationDecided($context, $result));
        ($this->dispatch)(new AccessGranted($context, $result));
        ($this->dispatch)(new AccessBypassed(context: $context, result: $result, bypassRole: $bypassRole));
    }
}
