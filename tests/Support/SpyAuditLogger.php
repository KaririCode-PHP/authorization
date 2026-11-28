<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Support;

use KaririCode\Authorization\Contract\AuthorizationAuditLogger;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

/** Records audit calls; optionally fails like a broken sink. */
final class SpyAuditLogger implements AuthorizationAuditLogger
{
    /** @var list<array{string, AuthorizationResult}> */
    public array $calls = [];

    public function __construct(private readonly ?\Throwable $failure = null) {}

    public function recordDecision(AuthorizationContext $context, AuthorizationResult $result): void
    {
        $this->calls[] = ['decision', $result];
        $this->failIfConfigured();
    }

    public function recordBypass(AuthorizationContext $context, AuthorizationResult $result, string $bypassRole): void
    {
        $this->calls[] = ['bypass:' . $bypassRole, $result];
        $this->failIfConfigured();
    }

    private function failIfConfigured(): void
    {
        if (null !== $this->failure) {
            throw $this->failure;
        }
    }
}
