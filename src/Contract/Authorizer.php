<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Contract;

use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;
use KaririCode\Authorization\ValueObject\ResourceIdentifier;
use KaririCode\Contract\Security\Identity;

// ── Authorizer Contract ──────────────────────────────────────────────

/**
 * Entry point of the authorization domain: decides whether an identity may
 * perform an action on a resource.
 *
 * Preconditions: the identity is the caller's Contract\Security\Identity —
 * an anonymous caller is one too. Denial is an AuthorizationResult, never an
 * exception. Invalid input raises InvalidContextException (Validation);
 * failures of policies, loaders or the audit trail propagate, so a caller
 * without a result cannot proceed (OWASP ASVS 5.0 16.5.3). A resource is a
 * ResourceIdentifier, a ResourceOwner or a "type" / "type#id" reference.
 *
 * Thread-safety: implementations are stateless after construction and may be
 * shared across requests and coroutines.
 *
 * Side effects: implementations write the audit trail for every decision.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Core\LayeredAuthorizer;
 * use KaririCode\Authorization\Core\Policy\AlwaysGrantPolicy;
 * use KaririCode\Authorization\Core\PolicyRegistry;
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
 * $audit = new LoggingBridge(info: fn () => null, warning: fn () => null);
 * $registry = new PolicyRegistry()->withTypePolicy('status-page', new AlwaysGrantPolicy());
 * $authorizer = new LayeredAuthorizer($registry, $audit);
 *
 * assert($authorizer->can($identity, 'status.view', 'status-page#1'));
 * assert(!$authorizer->can($identity, 'invoice.approve', 'invoice#42'));   // denied by default
 * ```
 *
 * References: ARFA 1.3 P4; Spec V4.3.3 §8; ADR-001, ADR-003.
 *
 * @since 4.0.0
 *
 * @api
 */
interface Authorizer
{
    /** Full evaluation of a pre-built context (use for ABAC attributes and correlation ids). */
    public function authorize(AuthorizationContext $context): AuthorizationResult;

    /**
     * @param array<string, mixed> $attributes Supplementary ABAC attributes
     */
    public function can(
        Identity $identity,
        string $action,
        ResourceIdentifier|ResourceOwner|string|null $resource = null,
        array $attributes = [],
    ): bool;

    /**
     * @param array<string, mixed> $attributes Supplementary ABAC attributes
     */
    public function check(
        Identity $identity,
        string $action,
        ResourceIdentifier|ResourceOwner|string|null $resource = null,
        array $attributes = [],
    ): AuthorizationResult;
}
