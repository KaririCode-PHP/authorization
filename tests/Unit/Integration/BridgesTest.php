<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Unit\Integration;

use KaririCode\Authorization\Event\AccessBypassed;
use KaririCode\Authorization\Event\AccessDenied;
use KaririCode\Authorization\Event\AccessGranted;
use KaririCode\Authorization\Event\AuthorizationDecided;
use KaririCode\Authorization\Exception\AuditFailedException;
use KaririCode\Authorization\Integration\CacheBridge;
use KaririCode\Authorization\Integration\CompositeAuthorizationAuditLogger;
use KaririCode\Authorization\Integration\EventDispatcherBridge;
use KaririCode\Authorization\Integration\LoggingBridge;
use KaririCode\Authorization\Tests\Support\Fixtures;
use KaririCode\Authorization\Tests\Support\SpyAuditLogger;
use KaririCode\Authorization\ValueObject\AuthorizationResult;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(EventDispatcherBridge::class)]
#[CoversClass(LoggingBridge::class)]
#[CoversClass(CompositeAuthorizationAuditLogger::class)]
#[CoversClass(CacheBridge::class)]
final class BridgesTest extends TestCase
{
    #[Test]
    public function eventsFollowTheDecision(): void
    {
        $events = [];
        $bridge = new EventDispatcherBridge(static function (object $e) use (&$events): void {
            $events[] = $e::class;
        });
        $ctx = Fixtures::context();

        $bridge->recordDecision($ctx, AuthorizationResult::granted('ok'));
        $bridge->recordDecision($ctx, AuthorizationResult::denied('no'));
        $bridge->recordDecision($ctx, AuthorizationResult::abstain());
        $bridge->recordBypass($ctx, AuthorizationResult::bypassGranted('root'), 'root');

        self::assertSame([
            AuthorizationDecided::class, AccessGranted::class,
            AuthorizationDecided::class, AccessDenied::class,
            AuthorizationDecided::class,
            AuthorizationDecided::class, AccessGranted::class, AccessBypassed::class,
        ], $events);
    }

    #[Test]
    public function logRecordsCarryWhoWhatWhereWhenAtTheRightLevel(): void
    {
        $records = [];
        $info    = static function (string $message, array $fields) use (&$records): void {
            $records[] = ['info', $message, $fields];
        };
        $warning = static function (string $message, array $fields) use (&$records): void {
            $records[] = ['warning', $message, $fields];
        };

        $bridge = new LoggingBridge($info, $warning);
        $ctx    = new \KaririCode\Authorization\ValueObject\AuthorizationContext(
            identity: Fixtures::identity(),
            action: 'post.edit',
            resource: \KaririCode\Authorization\ValueObject\ResourceIdentifier::of('post', '42'),
            correlationId: 'trace-1',
        );

        $bridge->recordDecision($ctx, AuthorizationResult::denied('owner mismatch', 'PostPolicy'));
        $bridge->recordDecision($ctx, AuthorizationResult::abstain());
        $bridge->recordBypass($ctx, AuthorizationResult::bypassGranted('root'), 'root');

        self::assertSame(['warning', 'info', 'warning'], \array_column($records, 0));
        self::assertSame('Authorization abstained', $records[1][1]);
        $fields = $records[0][2];
        self::assertSame('authz.decision', $fields['event.type']);
        self::assertSame('user-1', $fields['actor.id']);
        self::assertSame('tenant-a', $fields['actor.tenant_id']);
        self::assertFalse($fields['actor.anonymous']);
        self::assertSame('42', $fields['authz.resource_id']);
        self::assertSame('Denied', $fields['authz.decision']);
        self::assertSame('trace-1', $fields['correlation.id']);
        self::assertIsString($fields['timestamp']);
        self::assertMatchesRegularExpression('/[+-]\d{2}:\d{2}$/', $fields['timestamp']);
        self::assertSame('root', $records[2][2]['authz.bypass_role']);
    }

    #[Test]
    public function theTenantComesFromTheConfiguredClaimAndIsEmptyWhenAbsent(): void
    {
        $records = [];
        $sink    = static function (string $message, array $fields) use (&$records): void {
            $records[] = $fields;
        };
        $bridge = new LoggingBridge($sink, $sink, tenantClaim: 'tid');
        $tid    = new \KaririCode\Authorization\Tests\Support\Principal(subject: 'u-1', claims: ['tid' => 't-9']);

        $bridge->recordDecision(Fixtures::context(identity: $tid), AuthorizationResult::granted('ok'));
        $bridge->recordDecision(Fixtures::context(identity: \KaririCode\Authorization\Tests\Support\Principal::anonymous()), AuthorizationResult::denied('no'));

        self::assertSame('t-9', $records[0]['actor.tenant_id']);
        self::assertSame('', $records[1]['actor.tenant_id']);
        self::assertTrue($records[1]['actor.anonymous']);
    }

    #[Test]
    #[Group('fail-closed')]
    public function theCompositeAttemptsEverySinkThenRaisesAllFailures(): void
    {
        $pdoLike = new \PDOException('SQLSTATE[HY000]');
        (new \ReflectionProperty(\Exception::class, 'code'))->setValue($pdoLike, 'HY000');
        $last = new SpyAuditLogger();

        $composite = new CompositeAuthorizationAuditLogger(
            new SpyAuditLogger($pdoLike),
            new SpyAuditLogger(new \RuntimeException('second')),
            $last,
        );

        try {
            $composite->recordDecision(Fixtures::context(), AuthorizationResult::granted('ok'));
            self::fail('Expected AuditFailedException');
        } catch (AuditFailedException $e) {
            self::assertCount(2, $e->failures);
            self::assertSame($pdoLike, $e->getPrevious());
            self::assertSame('HY000', $e->failures[0]->getCode());
            self::assertCount(1, $last->calls, 'later sinks still receive the record');
        }
    }

    #[Test]
    public function theCompositeForwardsBypassesToEverySink(): void
    {
        $a = new SpyAuditLogger();
        $b = new SpyAuditLogger();

        new CompositeAuthorizationAuditLogger($a, $b)->recordBypass(Fixtures::context(), AuthorizationResult::bypassGranted('root'), 'root');

        self::assertSame('bypass:root', $a->calls[0][0]);
        self::assertSame('bypass:root', $b->calls[0][0]);
    }

    #[Test]
    public function cacheRememberComputesOnlyOnAMiss(): void
    {
        /** @var array<string, mixed> $store */
        $store = [];
        $cache = new CacheBridge(
            get: static function (string $k) use (&$store): mixed {
                return $store[$k] ?? null;
            },
            set: static function (string $k, mixed $v, int $ttl) use (&$store): void {
                $store[$k] = $v;
            },
            delete: static function (string $k) use (&$store): void {
                unset($store[$k]);
            },
        );
        $calls   = 0;
        $compute = static function () use (&$calls): array {
            ++$calls;
            return ['post.edit'];
        };

        $first  = $cache->remember('k', 60, $compute);
        $second = $cache->remember('k', 60, $compute);

        self::assertSame($first, $second);
        self::assertSame(1, $calls);

        $cache->delete('k');
        self::assertSame('fallback', $cache->get('k', 'fallback'));
    }

    #[Test]
    public function cacheGetPrefersAStoredValueOverTheDefault(): void
    {
        /** @var array<string, mixed> $store */
        $store = [];
        $cache = new CacheBridge(
            get: static function (string $k) use (&$store): mixed {
                return $store[$k] ?? null;
            },
            set: static function (string $k, mixed $v, int $ttl) use (&$store): void {
                $store[$k] = $v;
            },
            delete: static function (string $k) use (&$store): void {
                unset($store[$k]);
            },
        );

        $cache->set('k', 'stored', 60);

        self::assertSame('stored', $cache->get('k', 'fallback'));
    }

    #[Test]
    public function bypassRecordsCarryTheFullLogSchema(): void
    {
        /** @var list<array<string, mixed>> $records */
        $records = [];
        $sink    = static function (string $message, array $fields) use (&$records): void {
            $records[] = $fields;
        };

        new LoggingBridge($sink, $sink)->recordBypass(
            Fixtures::context(),
            AuthorizationResult::bypassGranted('root', 'post.edit', 'post'),
            'root',
        );

        self::assertCount(1, $records);
        $fields = $records[0];
        self::assertSame('authz.bypass', $fields['event.type']);
        self::assertSame('user-1', $fields['actor.id']);
        self::assertSame('post.edit', $fields['authz.action']);
        self::assertSame('post', $fields['authz.resource_type']);
        self::assertSame('role_bypass[root]', $fields['authz.policy']);
        self::assertSame('Role bypass via "root".', $fields['authz.reason']);
        self::assertSame('root', $fields['authz.bypass_role']);
    }
}
