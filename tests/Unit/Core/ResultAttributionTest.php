<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Unit\Core;

use KaririCode\Authorization\Configuration\AuthorizerConfiguration;
use KaririCode\Authorization\Core\FallbackLayers;
use KaririCode\Authorization\Core\LayeredAuthorizer;
use KaririCode\Authorization\Core\Policy\CompositePolicy;
use KaririCode\Authorization\Core\PolicyRegistry;
use KaririCode\Authorization\Enum\AccessStrategy;
use KaririCode\Authorization\Enum\Decision;
use KaririCode\Authorization\Tests\Support\Fixtures;
use KaririCode\Authorization\Tests\Support\InMemoryAclLoader;
use KaririCode\Authorization\Tests\Support\InMemoryPermissionLoader;
use KaririCode\Authorization\Tests\Support\SpyAuditLogger;
use KaririCode\Authorization\Tests\Support\StubPolicy;
use KaririCode\Authorization\ValueObject\AclEntry;
use KaririCode\Authorization\ValueObject\Permission;
use KaririCode\Authorization\ValueObject\ResourceIdentifier;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Audit attribution: every verdict names the action, the resource type and
 * the deciding policy — gaps found by mutation testing.
 */
#[CoversClass(LayeredAuthorizer::class)]
#[CoversClass(FallbackLayers::class)]
#[CoversClass(CompositePolicy::class)]
final class ResultAttributionTest extends TestCase
{
    #[Test]
    public function everyPipelinePathCarriesActionAndResourceType(): void
    {
        $post    = ResourceIdentifier::of('post', '42');
        $audit   = new SpyAuditLogger();
        $context = Fixtures::context(resource: $post);

        $results = [
            new LayeredAuthorizer(new PolicyRegistry(), $audit, new FallbackLayers(
                permissions: new InMemoryPermissionLoader(['user-1' => ['post.edit']]),
            ))->authorize($context),
            new LayeredAuthorizer(new PolicyRegistry(), $audit, new FallbackLayers(
                acl: new InMemoryAclLoader([new AclEntry('user-1', $post, [Permission::of('post.edit')])]),
            ))->authorize($context),
            new LayeredAuthorizer(new PolicyRegistry(), $audit)->authorize($context),
            new LayeredAuthorizer(new PolicyRegistry(), $audit, configuration: new AuthorizerConfiguration(bypassRole: 'root'))
                ->authorize(Fixtures::context(resource: $post, identity: Fixtures::identity(roles: ['root']))),
        ];

        self::assertSame([true, true, false, true], \array_map(static fn($r): bool => $r->isGranted(), $results));
        foreach ($results as $result) {
            self::assertSame('post.edit', $result->action);
            self::assertSame('post', $result->resourceType);
        }
    }

    #[Test]
    public function verdictsSynthesizedByACompositeCarryTheResourceType(): void
    {
        $context = Fixtures::context(resource: ResourceIdentifier::of('invoice', '7'));

        foreach ([AccessStrategy::AnyOf, AccessStrategy::AllOf, AccessStrategy::DenyOverrides] as $strategy) {
            $result = new CompositePolicy([new StubPolicy('silent', Decision::Abstain)], $strategy)->evaluate($context);
            self::assertSame('invoice', $result->resourceType, $strategy->name);
        }
    }

    #[Test]
    public function compositesAttributeTheFirstDecisiveDelegate(): void
    {
        $context = Fixtures::context();

        $veto = new CompositePolicy(
            [new StubPolicy('ok', Decision::Granted), new StubPolicy('veto', Decision::Denied)],
            AccessStrategy::AllOf,
        )->evaluate($context);
        $unanimous = new CompositePolicy(
            [new StubPolicy('first', Decision::Granted), new StubPolicy('second', Decision::Granted)],
            AccessStrategy::AllOf,
        )->evaluate($context);
        $denials = new CompositePolicy(
            [new StubPolicy('d1', Decision::Denied), new StubPolicy('d2', Decision::Denied)],
            AccessStrategy::GrantOverrides,
        )->evaluate($context);

        self::assertSame('veto', $veto->policyName);
        self::assertSame('first', $unanimous->policyName);
        self::assertSame('d1', $denials->policyName);
    }

    #[Test]
    public function aCompositeDoesNotApplyWhenNoDelegateApplies(): void
    {
        $composite = new CompositePolicy([new StubPolicy('elsewhere', Decision::Granted, applies: false)]);

        self::assertFalse($composite->appliesTo(Fixtures::context()));
    }
}
