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
 *     $tenant = (string) $identity->claim('tenant_id', '');
 *     $roles  = $roleLoader->loadMany($identity->roles, $tenant);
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
