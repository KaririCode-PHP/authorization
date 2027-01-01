<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Unit\Core;

use KaririCode\Authorization\Core\PolicyRegistry;
use KaririCode\Authorization\Enum\Decision;
use KaririCode\Authorization\Exception\AzCode;
use KaririCode\Authorization\Exception\InvalidConfigurationException;
use KaririCode\Authorization\Tests\Support\Fixtures;
use KaririCode\Authorization\Tests\Support\StubPolicy;
use KaririCode\Authorization\ValueObject\PolicyDescriptor;
use KaririCode\Authorization\ValueObject\ResourceIdentifier;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(PolicyRegistry::class)]
final class PolicyRegistryTest extends TestCase
{
    #[Test]
    public function withersReturnANewRegistryAndLeaveTheOriginalUntouched(): void
    {
        $empty = new PolicyRegistry();
        $full  = $empty->withTypePolicy('post', new StubPolicy('post', Decision::Granted));

        self::assertNotSame($empty, $full);
        self::assertCount(0, $empty);
        self::assertCount(1, $full);
        self::assertTrue($full->hasType('post'));
        self::assertFalse($empty->hasType('post'));
    }

    #[Test]
    public function resolutionIsTypeSpecificFirstThenGlobalFilteredAndDeduplicated(): void
    {
        $shared   = new StubPolicy('shared', Decision::Granted);
        $specific = new StubPolicy('specific', Decision::Granted);
        $skipped  = new StubPolicy('skipped', Decision::Granted, applies: false);

        $registry = new PolicyRegistry()
            ->withGlobalPolicy($shared)
            ->withTypePolicy('post', $specific)
            ->withTypePolicy('post', $shared)
            ->withTypePolicy('post', $skipped)
            ->withTypePolicy('comment', new StubPolicy('comment', Decision::Granted));

        $resolved = $registry->resolveForContext(Fixtures::context(resource: ResourceIdentifier::of('post', '1')));

        self::assertSame(['specific', 'shared'], \array_map(static fn($p) => $p->policyName(), $resolved));
    }

    #[Test]
    public function theSameInstanceMayServeSeveralTypesButNamesMustBeUnique(): void
    {
        $shared   = new StubPolicy('owner', Decision::Granted);
        $registry = new PolicyRegistry(['post' => [$shared], 'comment' => [$shared]]);

        self::assertSame($shared, $registry->findByName('owner'));
        self::assertCount(1, $registry);

        $this->expectException(InvalidConfigurationException::class);
        $registry->withGlobalPolicy(new StubPolicy('owner', Decision::Denied));
    }

    #[Test]
    public function anEmptyResourceTypeKeyIsRejected(): void
    {
        $this->expectException(InvalidConfigurationException::class);

        new PolicyRegistry(['' => [new StubPolicy('x', Decision::Granted)]]);
    }

    #[Test]
    #[Group('fail-closed')]
    public function theWildcardOfDescriptorsIsNoResourceType(): void
    {
        try {
            new PolicyRegistry()->withTypePolicy('*', new StubPolicy('x', Decision::Denied));
            self::fail("'*' was accepted as a resource type");
        } catch (InvalidConfigurationException $refused) {
            self::assertSame(AzCode::WildcardResourceType->value, $refused->getCode());
            self::assertStringContainsString('withGlobalPolicy()', $refused->getMessage());
        }
    }

    #[Test]
    public function descriptorsListEveryRegistration(): void
    {
        $registry = new PolicyRegistry(['post' => [new StubPolicy('post', Decision::Granted)]], [new StubPolicy('ip', Decision::Abstain)]);

        $pairs = \array_map(static fn(PolicyDescriptor $d): string => $d->resourceType . ':' . $d->policyName, $registry->descriptors());

        self::assertSame(['post:post', PolicyDescriptor::GLOBAL . ':ip'], $pairs);
        self::assertNull($registry->findByName('missing'));
    }

    /** PHP turns the array key '42' into an integer; the descriptor gives the type as a string. */
    #[Test]
    public function descriptorsListAPolicyOfANumericType(): void
    {
        $registry = new PolicyRegistry()->withTypePolicy('42', new StubPolicy('answer', Decision::Denied));

        self::assertSame('42', $registry->descriptors()[0]->resourceType);
    }

    #[Test]
    public function everyRegistrationIsKeptInOrderAndIndexedByName(): void
    {
        $a  = new StubPolicy('a', Decision::Granted);
        $b  = new StubPolicy('b', Decision::Granted);
        $g1 = new StubPolicy('g1', Decision::Granted);
        $g2 = new StubPolicy('g2', Decision::Granted);

        $registry = new PolicyRegistry()
            ->withTypePolicy('post', $a)
            ->withTypePolicy('post', $b)
            ->withGlobalPolicy($g1)
            ->withGlobalPolicy($g2);

        $names = \array_map(static fn($p): string => $p->policyName(), $registry->resolveForContext(Fixtures::context()));

        self::assertSame(['a', 'b', 'g1', 'g2'], $names);
        foreach ([$a, $b, $g1, $g2] as $policy) {
            self::assertSame($policy, $registry->findByName($policy->policyName()));
        }
        self::assertCount(4, $registry);
    }
}
