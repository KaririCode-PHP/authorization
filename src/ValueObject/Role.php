<?php

declare(strict_types=1);

namespace KaririCode\Authorization\ValueObject;

use KaririCode\Authorization\Exception\InvalidConfigurationException;

// ── Role ValueObject ─────────────────────────────────────────────────

/**
 * A named set of permissions, as loaded by a RoleLoader.
 *
 * Preconditions: a non-empty name (InvalidConfigurationException 7354).
 *
 * Thread-safety: immutable value object; share freely.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\ValueObject\Permission;
 * use KaririCode\Authorization\ValueObject\Role;
 *
 * $editor = new Role('editor', [Permission::of('post.edit'), Permission::of('media.upload')]);
 *
 * assert($editor->hasPermission('post.edit'));
 * assert(count($editor->permissionsInScope('post')) === 1);
 * ```
 *
 * References: ANSI/INCITS 359-2004.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class Role
{
    /**
     * @param string           $name        Canonical role name (e.g. "editor", "admin")
     * @param list<Permission> $permissions All permissions this role grants (flat, post-hierarchy expansion)
     * @param string           $description Human-readable description for admin UIs
     */
    public function __construct(
        public string $name,
        public array $permissions,
        public string $description = '',
    ) {
        if ('' === $this->name) {
            throw InvalidConfigurationException::emptyRoleName();
        }
    }

    /**
     * Whether this role grants the named permission.
     *
     * Comparison is by Permission::$name (value equality).
     */
    public function hasPermission(string $permissionName): bool
    {
        return \array_any(
            $this->permissions,
            fn(Permission $p) => $p->name === $permissionName,
        );
    }

    /**
     * All permissions in the given scope (e.g. all "post.*" permissions).
     *
     * @return list<Permission>
     */
    public function permissionsInScope(string $scope): array
    {
        return \array_values(
            \array_filter($this->permissions, fn(Permission $p) => $p->inScope($scope)),
        );
    }

    public function equals(self $other): bool
    {
        return $this->name === $other->name;
    }
}
