<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Support;

use KaririCode\Authorization\Contract\PermissionLoader;
use KaririCode\Authorization\ValueObject\Permission;
use KaririCode\Contract\Security\Identity;

/** RBAC double: identity id → permission names. */
final readonly class InMemoryPermissionLoader implements PermissionLoader
{
    /** @param array<string, list<string>> $grants */
    public function __construct(private array $grants = []) {}

    public function loadForIdentity(Identity $identity): array
    {
        return \array_map(Permission::of(...), $this->grants[$identity->subject] ?? []);
    }

    public function hasPermission(Identity $identity, string $permissionName): bool
    {
        return \in_array($permissionName, $this->grants[$identity->subject] ?? [], true);
    }
}
