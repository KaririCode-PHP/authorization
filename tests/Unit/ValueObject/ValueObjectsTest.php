<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Unit\ValueObject;

use KaririCode\Authorization\Configuration\AuthorizerConfiguration;
use KaririCode\Authorization\Contract\ResourceOwner;
use KaririCode\Authorization\Exception\InvalidConfigurationException;
use KaririCode\Authorization\Exception\InvalidContextException;
use KaririCode\Authorization\Tests\Support\Fixtures;
use KaririCode\Authorization\ValueObject\AclEntry;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;
use KaririCode\Authorization\ValueObject\Permission;
use KaririCode\Authorization\ValueObject\PolicyDescriptor;
use KaririCode\Authorization\ValueObject\ResourceIdentifier;
use KaririCode\Authorization\ValueObject\Role;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(Permission::class)]
#[CoversClass(ResourceIdentifier::class)]
#[CoversClass(AuthorizationContext::class)]
#[CoversClass(AuthorizationResult::class)]
#[CoversClass(AclEntry::class)]
#[CoversClass(Role::class)]
#[CoversClass(PolicyDescriptor::class)]
#[CoversClass(AuthorizerConfiguration::class)]
final class ValueObjectsTest extends TestCase
{
    #[Test]
    public function permissionScopeIsDerivedFromTheFirstSegment(): void
    {
        $permission = Permission::of('billing.invoice.approve', 'Approve invoices');

        self::assertSame('billing', $permission->scope);
        self::assertTrue($permission->inScope('billing'));
        self::assertTrue($permission->equals(new Permission('billing.invoice.approve')));
    }

    /** @return iterable<string, array{string}> */
    public static function malformedPermissions(): iterable
    {
        yield 'no dot' => ['post'];
        yield 'trailing dot' => ['post.'];
        yield 'leading dot' => ['.create'];
        yield 'empty segment' => ['post..create'];
        yield 'empty' => [''];
    }

    #[Test]
    #[DataProvider('malformedPermissions')]
    public function malformedPermissionNamesAreRejected(string $name): void
    {
        $this->expectException(InvalidConfigurationException::class);

        Permission::of($name);
    }

    #[Test]
    public function resourceReferencesRoundTrip(): void
    {
        $owner = new class implements ResourceOwner {
            public string $resourceType = 'invoice';

            public string $resourceId = 'a#b';
        };

        self::assertTrue(ResourceIdentifier::parse('post#42')->equals(ResourceIdentifier::of('post', '42')));
        self::assertFalse(ResourceIdentifier::parse('post')->isInstanceLevel());
        self::assertSame('invoice#a#b', ResourceIdentifier::fromOwner($owner)->toString());
        self::assertTrue(ResourceIdentifier::parse('invoice#a#b')->equals(ResourceIdentifier::fromOwner($owner)));
        self::assertSame('post', ResourceIdentifier::classLevel('post')->toString());
    }

    /** @return iterable<string, array{string}> */
    public static function invalidTypes(): iterable
    {
        yield 'empty' => [''];
        yield 'separator' => ['po#st'];
    }

    #[Test]
    #[DataProvider('invalidTypes')]
    public function resourceTypesMustBeNonEmptyAndSeparatorFree(string $type): void
    {
        $this->expectException(InvalidContextException::class);

        new ResourceIdentifier($type, '1');
    }

    #[Test]
    public function anExplicitNullAttributeIsNotReplacedByTheDefault(): void
    {
        $context = Fixtures::context(attributes: ['ownerId' => null]);

        self::assertTrue($context->hasAttribute('ownerId'));
        self::assertNull($context->attribute('ownerId', 'fallback'));
        self::assertSame('fallback', $context->attribute('missing', 'fallback'));
        self::assertFalse($context->hasAttribute('missing'));
    }

    #[Test]
    public function anEmptyActionIsRejected(): void
    {
        $this->expectException(InvalidContextException::class);

        new AuthorizationContext(Fixtures::identity(), '');
    }

    #[Test]
    public function resultFactoriesSetDecisionAndAttribution(): void
    {
        self::assertTrue(AuthorizationResult::granted('ok', 'P', 'post.edit', 'post')->isGranted());
        self::assertTrue(AuthorizationResult::denied('no')->isDenied());
        self::assertTrue(AuthorizationResult::abstain()->decision->isAbstain());
        self::assertNull(AuthorizationResult::implicitDeny('post.edit', 'post')->policyName);
        self::assertSame('role_bypass[root]', AuthorizationResult::bypassGranted('root')->policyName);
    }

    #[Test]
    public function aclEntriesExpireAtTheGivenInstant(): void
    {
        $at    = new \DateTimeImmutable('2026-06-01T00:00:00+00:00');
        $entry = new AclEntry('user-1', ResourceIdentifier::of('report', '1'), [Permission::of('report.view')], $at);

        self::assertTrue($entry->grants('report.view', $at->modify('-1 second')));
        self::assertFalse($entry->grants('report.view', $at));
        self::assertFalse($entry->grants('report.delete', $at->modify('-1 day')));
    }

    #[Test]
    public function rolesAndDescriptorsExposeTheirData(): void
    {
        $role = new Role('editor', [Permission::of('post.edit'), Permission::of('comment.delete')]);

        self::assertTrue($role->hasPermission('post.edit'));
        self::assertCount(1, $role->permissionsInScope('comment'));
        self::assertSame('*', PolicyDescriptor::GLOBAL);
    }

    #[Test]
    public function anEmptyBypassRoleIsAConfigurationError(): void
    {
        self::assertNull(new AuthorizerConfiguration()->bypassRole);

        $this->expectException(InvalidConfigurationException::class);
        new AuthorizerConfiguration(bypassRole: '');
    }

    #[Test]
    public function valueObjectQueriesAreExact(): void
    {
        $at    = new \DateTimeImmutable('2026-06-01T00:00:00+00:00');
        $entry = new AclEntry('user-1', ResourceIdentifier::of('report', '1'), [], $at);
        self::assertTrue($entry->isValidAt($at->modify('-1 second')));
        self::assertFalse($entry->isValidAt($at));

        self::assertSame('a#b', ResourceIdentifier::parse('invoice#a#b')->id);
        self::assertFalse(ResourceIdentifier::of('post', '1')->equals(ResourceIdentifier::of('post', '2')));
        self::assertFalse(ResourceIdentifier::of('post', '1')->equals(ResourceIdentifier::of('page', '1')));

        $role    = new Role('editor', [Permission::of('post.edit'), Permission::of('comment.delete')]);
        $inScope = $role->permissionsInScope('comment');
        self::assertFalse($role->hasPermission('post.delete'));
        self::assertSame([0], \array_keys($inScope));
        self::assertSame('comment.delete', $inScope[0]->name);
    }
}
