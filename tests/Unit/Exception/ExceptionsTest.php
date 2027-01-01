<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Unit\Exception;

use KaririCode\Authorization\Enum\Decision;
use KaririCode\Authorization\Enum\Effect;
use KaririCode\Authorization\Exception\AccessDeniedException;
use KaririCode\Authorization\Exception\AuditFailedException;
use KaririCode\Authorization\Exception\AuthenticationRequiredException;
use KaririCode\Authorization\Exception\AzCode;
use KaririCode\Authorization\Exception\IdentityMissingException;
use KaririCode\Authorization\Exception\InvalidConfigurationException;
use KaririCode\Authorization\Exception\InvalidContextException;
use KaririCode\Authorization\Exception\PolicyNotFoundException;
use KaririCode\Authorization\Exception\UnresolvableResourceException;
use KaririCode\Contract\Exception\Configuration;
use KaririCode\Contract\Exception\NotFound;
use KaririCode\Contract\Exception\PermissionDenied;
use KaririCode\Contract\Exception\Runtime;
use KaririCode\Contract\Exception\Unauthenticated;
use KaririCode\Contract\Exception\Validation;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(PolicyNotFoundException::class)]
#[CoversClass(UnresolvableResourceException::class)]
#[CoversClass(AuditFailedException::class)]
#[CoversClass(InvalidContextException::class)]
#[CoversClass(InvalidConfigurationException::class)]
#[CoversClass(AccessDeniedException::class)]
#[CoversClass(AuthenticationRequiredException::class)]
#[CoversClass(IdentityMissingException::class)]
#[CoversClass(AzCode::class)]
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
        self::assertInstanceOf(PermissionDenied::class, AccessDeniedException::forAction('invoice.approve'));
        self::assertInstanceOf(Unauthenticated::class, AuthenticationRequiredException::forAction('invoice.approve'));
        self::assertInstanceOf(Configuration::class, IdentityMissingException::notOnRequest('identity'));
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
            InvalidConfigurationException::wildcardResourceType(),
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
            AccessDeniedException::forAction('maria@example.test'),
            AuthenticationRequiredException::forAction('secret-token-123'),
            IdentityMissingException::notOnRequest('maria@example.test'),
        ];
        $codes = [];

        foreach ($samples as $exception) {
            self::assertStringStartsWith(\sprintf('[AZ_%d] ', $exception->errorCode->value), $exception->getMessage());
            self::assertSame($exception->errorCode->value, $exception->getCode());
            self::assertStringNotContainsString('maria@example.test', $exception->getMessage());
            self::assertStringNotContainsString('secret-token-123', $exception->getMessage());
            $codes[] = $exception->errorCode->value;
        }

        self::assertSame([7340, 7341, 7350, 7351, 7352, 7361, 7353, 7354, 7355, 7356, 7357, 7358, 7359, 7360, 7311, 7320, 7330, 7370, 7371, 7372], $codes);
    }

    #[Test]
    public function everyFactoryUsesItsTypedCodeInsideTheComponentRange(): void
    {
        $codes = [
            PolicyNotFoundException::forResourceType('t')->errorCode,
            PolicyNotFoundException::byName('n')->errorCode,
            UnresolvableResourceException::notFound('t', '1')->errorCode,
            AuditFailedException::fromFailures([new \RuntimeException('x')])->errorCode,
            AccessDeniedException::forAction('a.b')->errorCode,
            AuthenticationRequiredException::forAction('a.b')->errorCode,
            IdentityMissingException::notOnRequest('identity')->errorCode,
        ];

        self::assertSame([AzCode::PolicyNotFoundForResourceType, AzCode::PolicyNotFoundByName, AzCode::UnresolvableResource, AzCode::AuditSinkFailed, AzCode::AccessDenied, AzCode::AuthenticationRequired, AzCode::IdentityMissing], $codes);
        self::assertSame('AZ', AzCode::prefix());
        self::assertSame([7300, 7499], [AzCode::block()->first, AzCode::block()->last]);
        foreach (AzCode::cases() as $case) {
            self::assertTrue(AzCode::block()->contains($case->value), $case->name);
        }
    }

    #[Test]
    public function theRejectedIdentifierIsDataNotText(): void
    {
        $duplicate   = InvalidConfigurationException::duplicatePolicyName('PostPolicy');
        $permission  = InvalidConfigurationException::malformedPermission('post.');
        $requirement = InvalidConfigurationException::emptyRequirement('RequiresScope');
        $byType      = PolicyNotFoundException::forResourceType('invoice');
        $byName      = PolicyNotFoundException::byName('PostPolicy');

        self::assertSame(
            ['PostPolicy', 'post.', 'RequiresScope', 'invoice', 'PostPolicy', null, null],
            [$duplicate->policyName, $permission->permission, $requirement->attribute, $byType->resourceType, $byName->policyName, $byType->policyName, $byName->resourceType],
        );
        self::assertSame(
            [
                '[AZ_7351] A different policy is already registered under the same name; policy names must be unique.',
                '[AZ_7310] No policy is registered for the resource type.',
                '[AZ_7311] The requested policy is not registered.',
            ],
            [$duplicate->getMessage(), $byType->getMessage(), $byName->getMessage()],
        );
        self::assertSame('[AZ_7358] A permission must be dot-notation with non-empty segments, e.g. "post.create".', $permission->getMessage());
        self::assertSame('[AZ_7357] An authorization attribute requires at least one non-empty name; an empty requirement would pass vacuously.', $requirement->getMessage());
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
