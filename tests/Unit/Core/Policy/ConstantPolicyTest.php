<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Unit\Core\Policy;

use KaririCode\Authorization\Core\Policy\AlwaysDenyPolicy;
use KaririCode\Authorization\Core\Policy\AlwaysGrantPolicy;
use KaririCode\Authorization\Enum\Decision;
use KaririCode\Authorization\Tests\Support\Fixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(AlwaysDenyPolicy::class)]
#[CoversClass(AlwaysGrantPolicy::class)]
final class ConstantPolicyTest extends TestCase
{
    #[Test]
    public function aRetiredResourceIsDeniedWithAnAttributedReason(): void
    {
        $policy  = new AlwaysDenyPolicy('Retired resource.');
        $context = Fixtures::context();
        self::assertTrue($policy->appliesTo($context));
        $result = $policy->evaluate($context);
        self::assertSame(Decision::Denied, $result->decision);
        self::assertSame('Retired resource.', $result->reason);
        self::assertSame('AlwaysDenyPolicy', $result->policyName);
        self::assertSame('post', $result->resourceType);
    }

    #[Test]
    public function aPublicResourcePolicyReturnsItsDocumentedVerdict(): void
    {
        $policy  = new AlwaysGrantPolicy();
        $context = Fixtures::context(action: 'status.read');
        self::assertTrue($policy->appliesTo($context));
        $result = $policy->evaluate($context);
        self::assertSame(Decision::Granted, $result->decision);
        self::assertSame('AlwaysGrantPolicy', $result->policyName);
        self::assertSame('status.read', $result->action);
    }
}
