<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Unit\Core\Policy;

use KaririCode\Authorization\Core\Policy\AbstractPolicy;
use KaririCode\Authorization\Enum\Decision;
use KaririCode\Authorization\Tests\Support\Fixtures;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(AbstractPolicy::class)]
final class AbstractPolicyTest extends TestCase
{
    #[Test]
    #[DataProvider('decisions')]
    public function preservesScopeAndAttribution(string $action, bool $approved, Decision $expected): void
    {
        $policy = new class extends AbstractPolicy {
            public function policyName(): string
            {
                return 'ExamplePolicy';
            }

            public function appliesTo(AuthorizationContext $context): bool
            {
                return 'post.edit' === $context->action;
            }

            protected function evaluateAction(AuthorizationContext $context): AuthorizationResult
            {
                return true === $context->attribute('approved')
                    ? $this->granted('Approved.', $context)
                    : $this->denied('Not approved.', $context);
            }
        };

        $context = Fixtures::context(action: $action, attributes: ['approved' => $approved]);
        $result  = $policy->evaluate($context);
        self::assertSame($expected, $result->decision);
        self::assertSame('ExamplePolicy', $result->policyName);
        self::assertSame($action, $result->action);
        self::assertSame('post', $result->resourceType);
    }

    /** @return iterable<string, array{string, bool, Decision}> */
    public static function decisions(): iterable
    {
        yield 'outside scope' => ['post.read', true, Decision::Abstain];
        yield 'approved' => ['post.edit', true, Decision::Granted];
        yield 'not approved' => ['post.edit', false, Decision::Denied];
    }

    #[Test]
    public function aPreCheckDenialStopsEvaluation(): void
    {
        $policy = new class extends AbstractPolicy {
            public function policyName(): string
            {
                return 'MaintenancePolicy';
            }

            public function appliesTo(AuthorizationContext $context): bool
            {
                return true;
            }

            protected function before(AuthorizationContext $context): AuthorizationResult
            {
                return $this->denied('Unavailable.', $context);
            }

            protected function evaluateAction(AuthorizationContext $context): AuthorizationResult
            {
                throw new \LogicException('Action evaluation must not run after a pre-check verdict.');
            }
        };

        $context = new AuthorizationContext(identity: Fixtures::identity(), action: 'service.read');
        $result  = $policy->evaluate($context);
        self::assertSame(Decision::Denied, $result->decision);
        self::assertSame('Unavailable.', $result->reason);
        self::assertSame('', $result->resourceType);
    }
}
