<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Contract;

use KaririCode\Authorization\ValueObject\Role;

// ── RoleLoader Contract ──────────────────────────────────────────────

/**
 * Source of role definitions with their permissions, for applications that
 * store roles outside the code.
 *
 * Preconditions: loadByName() returns null for an unknown role (E-036);
 * lookups are scoped to the tenant passed in.
 *
 * Thread-safety: implementations must be safe to share across requests.
 *
 * Side effects: implementations typically query a database or a cache.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Contract\RoleLoader;
 * use KaririCode\Authorization\ValueObject\Permission;
 * use KaririCode\Authorization\ValueObject\Role;
 *
 * $loader = new class implements RoleLoader {
 *     public function loadByName(string $roleName, string $tenantId = ''): ?Role
 *     {
 *         return $roleName === 'editor' ? new Role('editor', [Permission::of('post.edit')]) : null;
 *     }
 *
 *     public function loadMany(array $roleNames, string $tenantId = ''): array
 *     {
 *         return array_values(array_filter(array_map($this->loadByName(...), $roleNames)));
 *     }
 * };
 * $roles = $loader->loadMany(['editor', 'ghost'], 'acme');
 *
 * assert(count($roles) === 1 && $roles[0]->hasPermission('post.edit'));
 * ```
 *
 * References: ANSI/INCITS 359-2004; Spec V4.3.3 §9.3 (E-036).
 *
 * @since 4.0.0
 *
 * @api
 */
interface RoleLoader
{
    /**
     * Load a single Role VO by name.
     *
     * @param string $roleName Canonical role name (e.g. "editor", "admin")
     * @param string $tenantId Tenant scope; empty string for global roles
     *
     * @return Role|null The role if found, null if not registered
     */
    public function loadByName(string $roleName, string $tenantId = ''): ?Role;

    /**
     * Load multiple Role VOs in a single call.
     *
     * Implementations SHOULD batch-fetch these rather than calling
     * `loadByName()` in a loop to avoid N+1 queries.
     *
     * @param list<string> $roleNames Role names to load
     * @param string       $tenantId  Tenant scope
     *
     * @return array<string, Role> Keyed by role name; missing roles are omitted
     */
    public function loadMany(array $roleNames, string $tenantId = ''): array;
}
