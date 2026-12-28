<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Contract;

use KaririCode\Authorization\ValueObject\Permission;
use KaririCode\Contract\Security\Identity;

// ── PermissionLoader Contract ────────────────────────────────────────

/**
 * RBAC source consulted when the policy stage abstains: maps an identity's
 * roles to the permissions it holds.
 *
 * Preconditions: implementations expand inherited roles themselves, for
 * example with RoleHierarchy::expandAll($identity->roles), and scope lookups
 * by tenant. Cached grants delay revocation: keep TTLs short or evict on
 * role change (OWASP ASVS 5.0 8.3.2).
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Contract\PermissionLoader;
 * use KaririCode\Authorization\Core\FallbackLayers;
 * use KaririCode\Authorization\Core\LayeredAuthorizer;
 * use KaririCode\Authorization\Core\PolicyRegistry;
 * use KaririCode\Authorization\Integration\LoggingBridge;
 * use KaririCode\Authorization\ValueObject\Permission;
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
 * $rbac = new class implements PermissionLoader {
 *     public function loadForIdentity(Identity $identity): array
 *     {
 *         return $identity->hasRole('editor') ? [Permission::of('post.edit')] : [];
 *     }
 *
 *     public function hasPermission(Identity $identity, string $permissionName): bool
 *     {
 *         $held = $this->loadForIdentity($identity);
 *
 *         return array_any($held, fn (Permission $p) => $p->name === $permissionName);
 *     }
 * };
 * $audit = new LoggingBridge(info: fn () => null, warning: fn () => null);
 *
 * $authorizer = new LayeredAuthorizer(new PolicyRegistry(), $audit, new FallbackLayers($rbac));
 * assert($authorizer->can($identity, 'post.edit'));
 * ```
 *
 * Thread-safety: implementations must be safe to share across requests.
 *
 * Side effects: implementations typically query a database or a cache.
 *
 * References: ANSI/INCITS 359-2004; OWASP ASVS 5.0 8.2.1, 8.3.2.
 *
 * @since 4.0.0
 *
 * @api
 */
interface PermissionLoader
{
    /**
     * Load all permissions the identity currently holds.
     *
     * Includes permissions inherited through role hierarchy expansion
     * (i.e. if "editor" inherits from "viewer", a user with "editor"
     * receives both "editor.*" and "viewer.*" permissions).
     *
     * @param Identity $identity The authenticated identity
     *
     * @return list<Permission> Flat, de-duplicated permission set
     */
    public function loadForIdentity(Identity $identity): array;

    /**
     * Check whether the identity holds a specific permission.
     *
     * Implementations MAY query only for the single permission rather
     * than loading the full set — use this overload for single-permission
     * hot paths to avoid loading all permissions unnecessarily.
     *
     * @param Identity $identity       The authenticated identity
     * @param string   $permissionName The permission name to check (e.g. "post.create")
     */
    public function hasPermission(Identity $identity, string $permissionName): bool;
}
