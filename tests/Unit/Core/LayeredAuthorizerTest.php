<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Unit\Core;

use KaririCode\Authorization\Configuration\AuthorizerConfiguration;
use KaririCode\Authorization\Contract\AclLoader;
use KaririCode\Authorization\Contract\AuthorizationAuditLogger;
use KaririCode\Authorization\Contract\ResourceOwner;
use KaririCode\Authorization\Core\FallbackLayers;
use KaririCode\Authorization\Core\LayeredAuthorizer;
use KaririCode\Authorization\Core\PolicyRegistry;
use KaririCode\Authorization\Enum\AccessStrategy;
use KaririCode\Authorization\Enum\Decision;
use KaririCode\Authorization\Exception\AuditFailedException;
use KaririCode\Authorization\Exception\AzCode;
use KaririCode\Authorization\Exception\InvalidContextException;
use KaririCode\Authorization\Tests\Support\Fixtures;
use KaririCode\Authorization\Tests\Support\InMemoryAclLoader;
use KaririCode\Authorization\Tests\Support\InMemoryPermissionLoader;
use KaririCode\Authorization\Tests\Support\SpyAuditLogger;
use KaririCode\Authorization\Tests\Support\StubPolicy;
use KaririCode\Authorization\ValueObject\AclEntry;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;
use KaririCode\Authorization\ValueObject\Permission;
use KaririCode\Authorization\ValueObject\ResourceIdentifier;
use KaririCode\Contract\Security\Identity;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(LayeredAuthorizer::class)]
#[CoversClass(FallbackLayers::class)]
final class LayeredAuthorizerTest extends TestCase
{
    private SpyAuditLogger $audit;

    protected function setUp(): void
    {
        $this->audit = new SpyAuditLogger();
    }

    #[Test]
    public function aPolicyGrantIsReturnedAndAudited(): void
    {
        $result = $this->authorizer(policies: [new StubPolicy('owner', Decision::Granted)])
            ->authorize(Fixtures::context());

        self::assertTrue($result->isGranted());
        self::assertSame('owner', $result->policyName);
        self::assertCount(1, $this->audit->calls);
        self::assertSame('decision', $this->audit->calls[0][0]);
    }

    #[Test]
    public function aPolicyDenyIsTerminalEvenWhenRbacWouldGrant(): void
    {
        $result = $this->authorizer(
            policies: [new StubPolicy('owner', Decision::Denied)],
            fallback: new FallbackLayers(permissions: new InMemoryPermissionLoader(['user-1' => ['post.edit']])),
        )->authorize(Fixtures::context());

        self::assertTrue($result->isDenied());
        self::assertSame('owner', $result->policyName);
    }

    #[Test]
    public function anAbstainingPolicyStageFallsThroughToRbac(): void
    {
        $result = $this->authorizer(
            policies: [new StubPolicy('owner', Decision::Abstain)],
            fallback: new FallbackLayers(permissions: new InMemoryPermissionLoader(['user-1' => ['post.edit']])),
        )->authorize(Fixtures::context());

        self::assertTrue($result->isGranted());
        self::assertNull($result->policyName);
        self::assertStringStartsWith('RBAC', $result->reason);
    }

    #[Test]
    public function aClosingStrategyBlocksTheFallback(): void
    {
        $result = $this->authorizer(
            policies: [new StubPolicy('owner', Decision::Abstain)],
            fallback: new FallbackLayers(permissions: new InMemoryPermissionLoader(['user-1' => ['post.edit']])),
            configuration: new AuthorizerConfiguration(strategy: AccessStrategy::AnyOf),
        )->authorize(Fixtures::context());

        self::assertTrue($result->isDenied());
    }

    #[Test]
    public function aclIsEvaluatedAtTheContextInstant(): void
    {
        $at      = new \DateTimeImmutable('2026-01-01T10:00:00+00:00');
        $post    = ResourceIdentifier::of('post', '42');
        $acl     = new InMemoryAclLoader([new AclEntry('user-1', $post, [Permission::of('post.edit')], $at->modify('+1 hour'))]);
        $context = new AuthorizationContext(Fixtures::identity(), 'post.edit', $post, requestedAt: $at);

        $result = $this->authorizer(fallback: new FallbackLayers(acl: $acl))->authorize($context);

        self::assertTrue($result->isGranted());
        self::assertSame($at, $acl->lastAt);
    }

    #[Test]
    public function anExpiredAclEntryDoesNotGrant(): void
    {
        $at      = new \DateTimeImmutable('2026-01-01T10:00:00+00:00');
        $post    = ResourceIdentifier::of('post', '42');
        $acl     = new InMemoryAclLoader([new AclEntry('user-1', $post, [Permission::of('post.edit')], $at)]);
        $context = new AuthorizationContext(Fixtures::identity(), 'post.edit', $post, requestedAt: $at);

        self::assertTrue($this->authorizer(fallback: new FallbackLayers(acl: $acl))->authorize($context)->isDenied());
    }

    #[Test]
    public function nothingDecidingMeansImplicitDeny(): void
    {
        $result = $this->authorizer()->authorize(Fixtures::context());

        self::assertTrue($result->isDenied());
        self::assertStringContainsString('closed-world', $result->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function theRoleBypassIsDisabledByDefault(): void
    {
        $superadmin = Fixtures::identity(roles: ['superadmin']);

        $result = $this->authorizer()->authorize(Fixtures::context(identity: $superadmin));

        self::assertTrue($result->isDenied());
        self::assertSame('decision', $this->audit->calls[0][0]);
    }

    #[Test]
    #[Group('fail-closed')]
    public function anOptInBypassSkipsPoliciesAndIsAuditedAsBypass(): void
    {
        $denying = new StubPolicy('deny-all', Decision::Denied);

        $result = $this->authorizer(
            policies: [$denying],
            configuration: new AuthorizerConfiguration(bypassRole: 'platform-root'),
        )->authorize(Fixtures::context(identity: Fixtures::identity(roles: ['platform-root'])));

        self::assertTrue($result->isGranted());
        self::assertSame('role_bypass[platform-root]', $result->policyName);
        self::assertSame(0, $denying->evaluations);
        self::assertSame(['bypass:platform-root'], \array_column($this->audit->calls, 0));
    }

    #[Test]
    #[Group('fail-closed')]
    public function anAnonymousCallerNeverBypassesEvenIfItReportsTheRole(): void
    {
        $forged = new \KaririCode\Authorization\Tests\Support\Principal(subject: '', roles: ['platform-root'], anonymous: true);

        $result = $this->authorizer(configuration: new AuthorizerConfiguration(bypassRole: 'platform-root'))
            ->authorize(Fixtures::context(identity: $forged));

        self::assertTrue($result->isDenied());
        self::assertSame('decision', $this->audit->calls[0][0]);
    }

    #[Test]
    public function anAnonymousCallerIsGrantedOnlyWhatAPolicyAllows(): void
    {
        $anonymous = \KaririCode\Authorization\Tests\Support\Principal::anonymous();
        $public    = $this->authorizer(policies: [new StubPolicy('public-page', Decision::Granted)]);

        self::assertTrue($public->can($anonymous, 'page.view', 'page#home'));
        self::assertFalse($this->authorizer()->can($anonymous, 'page.view', 'page#home'));
    }

    #[Test]
    #[Group('fail-closed')]
    public function anAuditFailureWithholdsTheDecision(): void
    {
        $authorizer = new LayeredAuthorizer(
            new PolicyRegistry(global: [new StubPolicy('owner', Decision::Granted)]),
            new SpyAuditLogger(new \RuntimeException('log disk full')),
        );

        try {
            $authorizer->authorize(Fixtures::context());
            self::fail('A grant that could not be audited must not be returned.');
        } catch (AuditFailedException $e) {
            self::assertSame(AzCode::AuditSinkFailed, $e->errorCode);
            self::assertInstanceOf(\RuntimeException::class, $e->getPrevious());
            self::assertCount(1, $e->failures);
        }
    }

    #[Test]
    #[Group('fail-closed')]
    public function anAuditFailureTheSinkAlreadyReportedIsNotWrappedAgain(): void
    {
        $reported   = AuditFailedException::fromFailures([new \RuntimeException('primary sink'), new \RuntimeException('replica sink')]);
        $authorizer = new LayeredAuthorizer(
            new PolicyRegistry(global: [new StubPolicy('owner', Decision::Granted)]),
            new SpyAuditLogger($reported),
        );

        try {
            $authorizer->authorize(Fixtures::context());
            self::fail('A grant that could not be audited must not be returned.');
        } catch (AuditFailedException $e) {
            self::assertSame($reported, $e);
            self::assertCount(2, $e->failures);
        }
    }

    #[Test]
    #[Group('fail-closed')]
    public function anAuditFailureOnTheBypassPathAlsoFailsClosed(): void
    {
        $authorizer = new LayeredAuthorizer(
            new PolicyRegistry(),
            new SpyAuditLogger(new \RuntimeException('sink down')),
            configuration: new AuthorizerConfiguration(bypassRole: 'root'),
        );

        $this->expectException(AuditFailedException::class);

        $authorizer->authorize(Fixtures::context(identity: Fixtures::identity(roles: ['root'])));
    }

    #[Test]
    public function aLoaderAndASinkMayNameTheirParametersAsTheyLike(): void
    {
        $acl = new class implements AclLoader {
            public function loadForResource(Identity $who, ResourceIdentifier $what): array
            {
                return [];
            }

            public function hasAclPermission(Identity $who, ResourceIdentifier $what, string $ability, \DateTimeImmutable $now): bool
            {
                return 'user-1' === $who->subject && 'post.edit' === $ability && $now > new \DateTimeImmutable('@0');
            }
        };
        $sink = new class implements AuthorizationAuditLogger {
            /** @var list<string> */
            public array $lines = [];

            public function recordDecision(AuthorizationContext $request, AuthorizationResult $outcome): void
            {
                $this->lines[] = 'decision ' . ($outcome->policyName ?? '-');
            }

            public function recordBypass(AuthorizationContext $request, AuthorizationResult $outcome, string $role): void
            {
                $this->lines[] = 'bypass ' . $role;
            }
        };
        $authorizer = new LayeredAuthorizer(
            new PolicyRegistry(),
            $sink,
            fallback: new FallbackLayers(acl: $acl),
            configuration: new AuthorizerConfiguration(bypassRole: 'root'),
        );

        self::assertTrue($authorizer->authorize(Fixtures::context())->isGranted());
        self::assertTrue($authorizer->authorize(Fixtures::context(identity: Fixtures::identity(roles: ['root'])))->isGranted());
        self::assertCount(2, $sink->lines);
        self::assertSame('bypass root', $sink->lines[1]);
    }

    #[Test]
    #[Group('fail-closed')]
    public function aPolicyExceptionPropagatesInsteadOfGranting(): void
    {
        $broken = new class implements \KaririCode\Authorization\Contract\Policy {
            public function evaluate(AuthorizationContext $context): \KaririCode\Authorization\ValueObject\AuthorizationResult
            {
                throw new \RuntimeException('policy store unreachable');
            }

            public function appliesTo(AuthorizationContext $context): bool
            {
                return true;
            }

            public function policyName(): string
            {
                return 'broken';
            }
        };

        $this->expectExceptionMessage('policy store unreachable');

        $this->authorizer(
            policies: [$broken],
            fallback: new FallbackLayers(permissions: new InMemoryPermissionLoader(['user-1' => ['post.edit']])),
        )->authorize(Fixtures::context());
    }

    #[Test]
    public function canAndCheckResolveEverySupportedResourceForm(): void
    {
        $seen   = new \ArrayObject();
        $policy = new class ($seen) implements \KaririCode\Authorization\Contract\Policy {
            /** @param \ArrayObject<int, string> $seen */
            public function __construct(private readonly \ArrayObject $seen) {}

            public function evaluate(AuthorizationContext $context): \KaririCode\Authorization\ValueObject\AuthorizationResult
            {
                $this->seen->append($context->resource?->toString() ?? '-');

                return \KaririCode\Authorization\ValueObject\AuthorizationResult::granted('ok', 'spy');
            }

            public function appliesTo(AuthorizationContext $context): bool
            {
                return true;
            }

            public function policyName(): string
            {
                return 'spy';
            }
        };
        $owner = new class implements ResourceOwner {
            public string $resourceType = 'post';

            public string $resourceId = '7';
        };

        $authorizer = $this->authorizer(policies: [$policy]);
        $identity   = Fixtures::identity();

        self::assertTrue($authorizer->can($identity, 'post.view', 'post#42'));
        self::assertTrue($authorizer->can($identity, 'post.create', 'post'));
        self::assertTrue($authorizer->can($identity, 'post.view', $owner));
        self::assertTrue($authorizer->can($identity, 'post.view', ResourceIdentifier::of('post', '9')));
        self::assertTrue($authorizer->check($identity, 'dashboard.view')->isGranted());
        self::assertSame(['post#42', 'post', 'post#7', 'post#9', '-'], $seen->getArrayCopy());
    }

    #[Test]
    public function aMalformedResourceReferenceIsRejected(): void
    {
        $this->expectException(InvalidContextException::class);

        $this->authorizer()->can(Fixtures::identity(), 'post.view', '#42');
    }

    /** @param list<StubPolicy|\KaririCode\Authorization\Contract\Policy> $policies */
    private function authorizer(
        array $policies = [],
        FallbackLayers $fallback = new FallbackLayers(),
        AuthorizerConfiguration $configuration = new AuthorizerConfiguration(),
    ): LayeredAuthorizer {
        return new LayeredAuthorizer(new PolicyRegistry(global: $policies), $this->audit, $fallback, $configuration);
    }
}
