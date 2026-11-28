<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Unit\Exception;

use KaririCode\Authorization\Enum\Decision;
use KaririCode\Authorization\Enum\Effect;
use KaririCode\Authorization\Exception\AuditFailedException;
use KaririCode\Authorization\Exception\InvalidConfigurationException;
use KaririCode\Authorization\Exception\InvalidContextException;
use KaririCode\Authorization\Exception\PolicyNotFoundException;
use KaririCode\Authorization\Exception\UnresolvableResourceException;
use KaririCode\Contract\Exception\Configuration;
use KaririCode\Contract\Exception\NotFound;
use KaririCode\Contract\Exception\Runtime;
use KaririCode\Contract\Exception\Validation;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(PolicyNotFoundException::class)]
#[CoversClass(UnresolvableResourceException::class)]
#[CoversClass(AuditFailedException::class)]
#[CoversClass(InvalidContextException::class)]
#[CoversClass(InvalidConfigurationException::class)]
#[CoversClass(Decision::class)]
#[CoversClass(Effect::class)]
final class ExceptionsTest extends TestCase
{
    #[Test]
    public function eachExceptionBelongsToTheContractFamilyItsEdgeStatusNeeds(): void
    {
        self::assertInstanceOf(Configuration::class, PolicyNotFoundException::byName('PostPolicy'));
        self::assertInstanceOf(NotFound::class, UnresolvableResourceException::notFound('post', '42'));
        self::assertInstanceOf(Runtime::class, AuditFailedException::fromFailures([new \RuntimeException('x')]));
        self::assertInstanceOf(Validation::class, InvalidContextException::emptyAction());
        self::assertInstanceOf(Configuration::class, InvalidConfigurationException::emptyComposite());
    }

    #[Test]
    public function everyMessageCarriesItsCodePrefixAndNoRequestData(): void
    {
        $samples = [
            InvalidContextException::emptyAction(),
            InvalidContextException::malformedResource(),
            InvalidConfigurationException::emptyBypassRole(),
            InvalidConfigurationException::duplicatePolicyName('PostPolicy'),
            InvalidConfigurationException::emptyResourceType(),
            InvalidConfigurationException::emptyComposite(),
            InvalidConfigurationException::emptyRoleName(),
            InvalidConfigurationException::selfInheritance('admin'),
            InvalidConfigurationException::roleCycle(['a', 'b', 'a']),
            InvalidConfigurationException::emptyRequirement('RequiresScope'),
            InvalidConfigurationException::malformedPermission('post.'),
            InvalidConfigurationException::emptyAclSubject(),
            InvalidConfigurationException::emptyPolicyName(),
            PolicyNotFoundException::byName('PostPolicy'),
            UnresolvableResourceException::notFound('user', 'maria@example.test'),
            AuditFailedException::fromFailures([new \RuntimeException('secret-token-123')]),
        ];
        $codes = [];

        foreach ($samples as $exception) {
            self::assertStringStartsWith(\sprintf('[AZ_%d] ', $exception->errorCode), $exception->getMessage());
            self::assertStringNotContainsString('maria@example.test', $exception->getMessage());
            self::assertStringNotContainsString('secret-token-123', $exception->getMessage());
            $codes[] = $exception->errorCode;
        }

        self::assertSame([7340, 7341, 7350, 7351, 7352, 7353, 7354, 7355, 7356, 7357, 7358, 7359, 7360, 7311, 7320, 7330], $codes);
    }

    #[Test]
    public function everyFactoryUsesItsTypedCodeInsideTheComponentRange(): void
    {
        $codes = [
            PolicyNotFoundException::forResourceType('t')->errorCode,
            PolicyNotFoundException::byName('n')->errorCode,
            UnresolvableResourceException::notFound('t', '1')->errorCode,
            AuditFailedException::fromFailures([new \RuntimeException('x')])->errorCode,
        ];

        self::assertSame([7310, 7311, 7320, 7330], $codes);
        foreach ($codes as $code) {
            self::assertGreaterThanOrEqual(7300, $code);
            self::assertLessThanOrEqual(7499, $code);
        }
    }

    #[Test]
    public function aResourceIdentifierNeverReachesTheMessage(): void
    {
        $exception = UnresolvableResourceException::notFound('user', 'maria@example.test');

        self::assertSame('[AZ_7320] Resource could not be resolved.', $exception->getMessage());
        self::assertSame('maria@example.test', $exception->resourceId);
        self::assertSame('user', $exception->resourceType);
    }

    #[Test]
    public function decisionAndEffectSemantics(): void
    {
        self::assertTrue(Decision::Granted->isTerminal());
        self::assertTrue(Decision::Denied->isTerminal());
        self::assertFalse(Decision::Abstain->isTerminal());
        self::assertSame(Decision::Granted, Effect::Allow->toDecision());
        self::assertSame(Decision::Denied, Effect::Deny->toDecision());
    }
}
