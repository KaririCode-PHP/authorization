<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Support;

use KaririCode\Authorization\Contract\AclLoader;
use KaririCode\Authorization\ValueObject\AclEntry;
use KaririCode\Authorization\ValueObject\ResourceIdentifier;
use KaririCode\Contract\Security\Identity;

/** ACL double backed by a list of entries; remembers the instant it was asked about. */
final class InMemoryAclLoader implements AclLoader
{
    public ?\DateTimeImmutable $lastAt = null;

    /** @param list<AclEntry> $entries */
    public function __construct(private readonly array $entries = []) {}

    public function loadForResource(Identity $identity, ResourceIdentifier $resource): array
    {
        return \array_values(\array_filter(
            $this->entries,
            static fn(AclEntry $e): bool => $e->subject === $identity->subject && $e->resource->equals($resource),
        ));
    }

    public function hasAclPermission(
        Identity $identity,
        ResourceIdentifier $resource,
        string $permissionName,
        \DateTimeImmutable $at,
    ): bool {
        $this->lastAt = $at;

        return \array_any(
            $this->loadForResource($identity, $resource),
            static fn(AclEntry $e): bool => $e->grants($permissionName, $at),
        );
    }
}
