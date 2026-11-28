<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Support;

use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\ResourceIdentifier;
use KaririCode\Contract\Security\Identity;

/** Object mother for the test suites. */
final class Fixtures
{
    /** @param list<string> $roles */
    public static function identity(string $id = 'user-1', array $roles = [], string $tenantId = 'tenant-a'): Identity
    {
        return new Principal(subject: $id, roles: $roles, claims: ['tenant_id' => $tenantId]);
    }

    /** @param array<string, mixed> $attributes */
    public static function context(
        string $action = 'post.edit',
        ?ResourceIdentifier $resource = null,
        array $attributes = [],
        ?Identity $identity = null,
    ): AuthorizationContext {
        return new AuthorizationContext(
            identity: $identity ?? self::identity(),
            action: $action,
            resource: $resource ?? ResourceIdentifier::of('post', '42'),
            attributes: $attributes,
        );
    }
}
