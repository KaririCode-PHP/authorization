<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Unit\Core;

use KaririCode\Authorization\Core\RoleHierarchy;
use KaririCode\Authorization\Exception\InvalidConfigurationException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(RoleHierarchy::class)]
final class RoleHierarchyTest extends TestCase
{
    #[Test]
    public function expansionIsTransitiveOrderedAndDeduplicated(): void
    {
        $hierarchy = new RoleHierarchy([
            'admin'     => ['editor', 'moderator'],
            'editor'    => ['viewer'],
            'moderator' => ['viewer', 'viewer'],
        ]);

        self::assertSame(['admin', 'editor', 'viewer', 'moderator'], $hierarchy->expand('admin'));
        self::assertSame(['editor', 'viewer', 'guest'], $hierarchy->expandAll(['editor', 'guest']));
        self::assertTrue($hierarchy->satisfies(['admin'], 'viewer'));
        self::assertFalse($hierarchy->satisfies(['viewer'], 'admin'));
        self::assertFalse($hierarchy->isEmpty());
        self::assertTrue(new RoleHierarchy()->isEmpty());
    }

    /** @return iterable<string, array{array<array-key, list<string>>}> */
    public static function invalidHierarchies(): iterable
    {
        yield 'self inheritance' => [['admin' => ['admin']]];
        yield 'self inheritance of a numeric name' => [['1' => ['1']]];
        yield 'cycle of numeric names' => [['1' => ['2'], '2' => ['1']]];
        yield 'direct cycle' => [['a' => ['b'], 'b' => ['a']]];
        yield 'transitive cycle' => [['a' => ['b'], 'b' => ['c'], 'c' => ['a']]];
        yield 'empty parent' => [['admin' => ['']]];
        yield 'blank role' => [[' ' => ['viewer']]];
    }

    /** @param array<array-key, list<string>> $inheritance */
    #[Test]
    #[DataProvider('invalidHierarchies')]
    public function invalidGraphsAreRejectedAtConstruction(array $inheritance): void
    {
        $this->expectException(InvalidConfigurationException::class);

        new RoleHierarchy($inheritance);
    }

    /** PHP turns the array key '1' into an integer; the role stays a string. */
    #[Test]
    public function aNumericRoleNameIsARoleLikeAnyOther(): void
    {
        $hierarchy = new RoleHierarchy(['1' => ['2'], '2' => ['viewer']]);

        self::assertSame(['1', '2', 'viewer'], $hierarchy->expand('1'));
        self::assertTrue($hierarchy->satisfies(['1'], 'viewer'));
    }

    #[Test]
    public function aDiamondIsNotACycle(): void
    {
        $hierarchy = new RoleHierarchy(['root' => ['left', 'right'], 'left' => ['base'], 'right' => ['base']]);

        self::assertSame(['root', 'left', 'base', 'right'], $hierarchy->expand('root'));
    }

    #[Test]
    public function errorsNameTheCyclePathAndTheSelfInheritingRole(): void
    {
        try {
            new RoleHierarchy(['a' => ['b'], 'b' => ['c'], 'c' => ['a']]);
            self::fail('A cycle must be rejected.');
        } catch (InvalidConfigurationException $e) {
            self::assertSame(['[AZ_7356] The role hierarchy contains a cycle.', ['a', 'b', 'c', 'a']], [$e->getMessage(), $e->cycle]);
        }

        try {
            new RoleHierarchy(['admin' => ['admin']]);
            self::fail('A role that inherits from itself must be rejected.');
        } catch (InvalidConfigurationException $e) {
            self::assertSame(['[AZ_7355] A role cannot inherit from itself.', 'admin'], [$e->getMessage(), $e->role]);
        }
    }
}
