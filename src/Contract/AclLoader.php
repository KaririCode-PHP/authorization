<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Contract;

use KaririCode\Authorization\ValueObject\AclEntry;
use KaririCode\Authorization\ValueObject\ResourceIdentifier;
use KaririCode\Contract\Security\Identity;

// ── ACL Loader Contract ──────────────────────────────────────────────

/**
 * Source of per-subject, per-resource grants — the finest-grained layer,
 * consulted only when policies abstain and RBAC does not grant.
 *
 * Preconditions: expiry is evaluated at the caller-supplied instant $at (the
 * context's requestedAt), never at the loader's own clock; entries are keyed
 * by Identity::$subject and scoped to the tenant (OWASP ASVS 5.0 8.4.1). With
 * several token issuers, subjects must be unique across them (10.3.3).
 * FallbackLayers calls hasAclPermission() with named arguments, so an
 * implementation keeps the parameter names of this interface; with another
 * name, PHP throws an Error for the unknown named parameter.
 *
 * Thread-safety: implementations must be safe to share across requests.
 *
 * Side effects: implementations typically query a database or a cache.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Contract\AclLoader;
 * use KaririCode\Authorization\Core\FallbackLayers;
 * use KaririCode\Authorization\Core\LayeredAuthorizer;
 * use KaririCode\Authorization\Core\PolicyRegistry;
 * use KaririCode\Authorization\Integration\LoggingBridge;
 * use KaririCode\Authorization\ValueObject\AclEntry;
 * use KaririCode\Authorization\ValueObject\Permission;
 * use KaririCode\Authorization\ValueObject\ResourceIdentifier;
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
 * $acl = new class implements AclLoader {
 *     public function loadForResource(Identity $identity, ResourceIdentifier $resource): array
 *     {
 *         return [new AclEntry('user-7', $resource, [Permission::of('report.view')])];
 *     }
 *
 *     public function hasAclPermission(
 *         Identity $identity,
 *         ResourceIdentifier $resource,
 *         string $permissionName,
 *         DateTimeImmutable $at,
 *     ): bool
 *     {
 *         $entries = $this->loadForResource($identity, $resource);
 *
 *         return array_any($entries, fn (AclEntry $e) => $e->grants($permissionName, $at));
 *     }
 * };
 * $audit = new LoggingBridge(info: fn () => null, warning: fn () => null);
 *
 * $authorizer = new LayeredAuthorizer(new PolicyRegistry(), $audit, new FallbackLayers(acl: $acl));
 * assert($authorizer->can($identity, 'report.view', 'report#7'));
 * ```
 *
 * References: OWASP ASVS 5.0 8.2.2, 8.4.1, 10.3.3.
 *
 * @since 4.0.0
 *
 * @api
 */
interface AclLoader
{
    /**
     * @return list<AclEntry> Entries for the identity on the resource (expired ones may be included)
     */
    public function loadForResource(Identity $identity, ResourceIdentifier $resource): array;

    /**
     * Whether a non-expired entry at `$at` grants `$permissionName`.
     */
    public function hasAclPermission(
        Identity $identity,
        ResourceIdentifier $resource,
        string $permissionName,
        \DateTimeImmutable $at,
    ): bool;
}
