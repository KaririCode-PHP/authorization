<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Integration;

use KaririCode\Authorization\Configuration\AuthorizerConfiguration;
use KaririCode\Authorization\Contract\ResourceOwner;
use KaririCode\Authorization\Core\FallbackLayers;
use KaririCode\Authorization\Core\LayeredAuthorizer;
use KaririCode\Authorization\Core\Policy\AbstractPolicy;
use KaririCode\Authorization\Core\PolicyRegistry;
use KaririCode\Authorization\Core\RoleHierarchy;
use KaririCode\Authorization\Event\AccessBypassed;
use KaririCode\Authorization\Event\AccessDenied;
use KaririCode\Authorization\Event\AccessGranted;
use KaririCode\Authorization\Event\AuthorizationDecided;
use KaririCode\Authorization\Integration\CompositeAuthorizationAuditLogger;
use KaririCode\Authorization\Integration\EventDispatcherBridge;
use KaririCode\Authorization\Integration\LoggingBridge;
use KaririCode\Authorization\Tests\Support\Fixtures;
use KaririCode\Authorization\Tests\Support\InMemoryAclLoader;
use KaririCode\Authorization\Tests\Support\InMemoryPermissionLoader;
use KaririCode\Authorization\ValueObject\AclEntry;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;
use KaririCode\Authorization\ValueObject\Permission;
use KaririCode\Authorization\ValueObject\ResourceIdentifier;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * End-to-end wiring of the public API with in-memory adapters: registry,
 * hierarchy-aware RBAC, ACL, both bridges behind the composite audit
 * logger, and the opt-in bypass.
 */
#[CoversNothing]
final class AuthorizationPipelineTest extends TestCase
{
    /** @var list<string> */
    private array $events = [];

    /** @var list<string> */
    private array $logs = [];

    #[Test]
    public function aRealisticSaasScenarioProducesTheExpectedDecisionsAndTrail(): void
    {
        $authorizer = $this->authorizer();
        $alice      = Fixtures::identity('alice', roles: ['editor']);
        $bob        = Fixtures::identity('bob', roles: ['viewer']);
        $mallory    = Fixtures::identity('mallory', roles: ['admin'], tenantId: 'tenant-b');

        $alicePost = new Post('10', authorId: 'alice', tenantId: 'tenant-a');
        // ABAC attributes are trusted server-side facts supplied by the caller (ASVS 8.3.1).
        $facts = ['authorId' => $alicePost->authorId, 'tenantId' => $alicePost->tenantId];

        self::assertTrue($authorizer->can($alice, 'post.delete', $alicePost, $facts), 'owner deletes own post');
        self::assertFalse($authorizer->can($bob, 'post.delete', $alicePost, $facts), 'non-owner is denied by the policy');
        self::assertTrue($authorizer->can($bob, 'post.view', $alicePost, $facts), 'policy abstains, RBAC grants via hierarchy');
        self::assertFalse($authorizer->can($mallory, 'post.view', $alicePost, $facts), 'cross-tenant deny beats RBAC (ASVS 8.4.1)');
        self::assertTrue($authorizer->can($bob, 'report.export', 'report#7'), 'ACL grant on a single report');
        self::assertFalse($authorizer->can($bob, 'report.export', 'report#8'), 'closed-world deny');

        $root = Fixtures::identity('ops', roles: ['platform-root']);
        self::assertTrue($authorizer->can($root, 'post.delete', $alicePost, $facts), 'opt-in bypass');

        self::assertCount(7, \array_keys($this->events, AuthorizationDecided::class, true));
        self::assertCount(3, \array_keys($this->events, AccessDenied::class, true));
        self::assertCount(4, \array_keys($this->events, AccessGranted::class, true));
        self::assertCount(1, \array_keys($this->events, AccessBypassed::class, true));
        self::assertSame(
            ['info', 'warning', 'info', 'warning', 'info', 'warning', 'warning'],
            $this->logs,
        );
    }

    private function authorizer(): LayeredAuthorizer
    {
        $hierarchy = new RoleHierarchy(['admin' => ['editor'], 'editor' => ['viewer']]);
        $grants    = ['viewer' => ['post.view'], 'editor' => ['post.edit'], 'admin' => ['post.delete']];
        $perUser   = [];
        foreach (['alice' => ['editor'], 'bob' => ['viewer'], 'mallory' => ['admin']] as $user => $roles) {
            $perUser[$user] = \array_merge(...\array_map(
                static fn(string $role): array => $grants[$role] ?? [],
                $hierarchy->expandAll($roles),
            ));
        }

        $audit = new CompositeAuthorizationAuditLogger(
            new LoggingBridge(
                info: function (string $message, array $fields): void {
                    $this->logs[] = 'info';
                },
                warning: function (string $message, array $fields): void {
                    $this->logs[] = 'warning';
                },
            ),
            new EventDispatcherBridge(function (object $event): void {
                $this->events[] = $event::class;
            }),
        );

        return new LayeredAuthorizer(
            policies: new PolicyRegistry()
                ->withTypePolicy('post', new PostOwnershipPolicy())
                ->withGlobalPolicy(new TenantBoundaryPolicy()),
            audit: $audit,
            fallback: new FallbackLayers(
                permissions: new InMemoryPermissionLoader($perUser),
                acl: new InMemoryAclLoader([
                    new AclEntry('bob', ResourceIdentifier::of('report', '7'), [Permission::of('report.export')]),
                ]),
            ),
            configuration: new AuthorizerConfiguration(bypassRole: 'platform-root'),
        );
    }
}

final readonly class Post implements ResourceOwner
{
    public string $resourceType;

    public function __construct(public string $resourceId, public string $authorId, public string $tenantId)
    {
        $this->resourceType = 'post';
    }
}

/** Deletion is owner-only; every other action is left to RBAC. */
final class PostOwnershipPolicy extends AbstractPolicy
{
    public function policyName(): string
    {
        return 'PostOwnershipPolicy';
    }

    public function appliesTo(AuthorizationContext $context): bool
    {
        return 'post' === $context->resource?->type;
    }

    protected function evaluateAction(AuthorizationContext $context): AuthorizationResult
    {
        return match ($context->action) {
            'post.delete' => $context->attribute('authorId') === $context->identity->subject
                ? $this->granted('Owner may delete.', $context)
                : $this->denied('Only the owner may delete.', $context),
            default => $this->abstain($context),
        };
    }
}

/** Cross-tenant guard (OWASP ASVS 5.0.0 8.4.1): deny or abstain, never grant. */
final class TenantBoundaryPolicy extends AbstractPolicy
{
    public function policyName(): string
    {
        return 'TenantBoundaryPolicy';
    }

    public function appliesTo(AuthorizationContext $context): bool
    {
        return $context->hasAttribute('tenantId');
    }

    protected function evaluateAction(AuthorizationContext $context): AuthorizationResult
    {
        return $context->attribute('tenantId') === $context->identity->claim('tenant_id')
            ? $this->abstain($context)
            : $this->denied('Cross-tenant access.', $context);
    }
}
