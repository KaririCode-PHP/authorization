<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Support;

use KaririCode\Authorization\Contract\Policy;
use KaririCode\Authorization\Enum\Decision;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

/** Policy double with a fixed verdict and applicability; counts evaluations. */
final class StubPolicy implements Policy
{
    public int $evaluations = 0;

    public function __construct(
        private readonly string $name,
        private readonly Decision $decision,
        private readonly bool $applies = true,
    ) {}

    public function evaluate(AuthorizationContext $context): AuthorizationResult
    {
        ++$this->evaluations;

        return new AuthorizationResult(
            decision: $this->decision,
            reason: $this->name . ' says ' . $this->decision->name,
            evaluatedAt: $context->requestedAt,
            policyName: $this->name,
            action: $context->action,
        );
    }

    public function appliesTo(AuthorizationContext $context): bool
    {
        return $this->applies;
    }

    public function policyName(): string
    {
        return $this->name;
    }
}
