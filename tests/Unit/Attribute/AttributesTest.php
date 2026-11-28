<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Unit\Attribute;

use KaririCode\Authorization\Attribute\RequirementList;
use KaririCode\Authorization\Attribute\RequiresPermission;
use KaririCode\Authorization\Attribute\RequiresPolicy;
use KaririCode\Authorization\Attribute\RequiresRole;
use KaririCode\Authorization\Attribute\RequiresScope;
use KaririCode\Authorization\Exception\InvalidConfigurationException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(RequiresPermission::class)]
#[CoversClass(RequiresRole::class)]
#[CoversClass(RequiresScope::class)]
#[CoversClass(RequiresPolicy::class)]
#[CoversClass(RequirementList::class)]
final class AttributesTest extends TestCase
{
    #[Test]
    public function aSingleNameBecomesAList(): void
    {
        self::assertSame(['post.create'], new RequiresPermission('post.create')->permissions);
        self::assertSame(['editor', 'admin'], new RequiresRole(['editor', 'admin'], requireAll: true)->roles);
        self::assertSame('PostPolicy', new RequiresPolicy('PostPolicy', 'post.edit')->policyName);
    }

    #[Test]
    #[Group('fail-closed')]
    public function anEmptyPermissionSetWouldPassVacuouslyAndIsRejected(): void
    {
        $this->expectException(InvalidConfigurationException::class);

        new RequiresPermission([], requireAll: true);
    }

    #[Test]
    public function scopesAreAllRequiredAndNeverEmpty(): void
    {
        self::assertSame(['orders:read', 'orders:write'], new RequiresScope(['orders:read', 'orders:write'])->scopes);

        $this->expectException(InvalidConfigurationException::class);
        new RequiresScope([]);
    }

    #[Test]
    #[Group('fail-closed')]
    public function aBlankRoleNameIsRejected(): void
    {
        $this->expectException(InvalidConfigurationException::class);

        new RequiresRole(['editor', ' ']);
    }

    #[Test]
    public function attributesAreReadableThroughReflection(): void
    {
        $method = new \ReflectionMethod(new class {
            #[RequiresPermission(['invoice.delete', 'billing.manage'], requireAll: true)]
            public function destroy(): void {}
        }, 'destroy');

        $attribute = $method->getAttributes(RequiresPermission::class)[0]->newInstance();

        self::assertTrue($attribute->requireAll);
        self::assertSame(['invoice.delete', 'billing.manage'], $attribute->permissions);
    }

    #[Test]
    public function anySingleRequirementSufficesByDefault(): void
    {
        self::assertFalse(new RequiresPermission(['post.edit', 'post.publish'])->requireAll);
        self::assertFalse(new RequiresRole(['editor', 'admin'])->requireAll);
    }
}
