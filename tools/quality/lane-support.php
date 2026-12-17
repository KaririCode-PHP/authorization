<?php

declare(strict_types=1);

/*
 * What both lanes share: an identity, a silent audit sink and a clock-free
 * policy, so a count holds the authorizer's own instructions.
 */

use KaririCode\Authorization\Contract\AuthorizationAuditLogger;
use KaririCode\Authorization\Core\Policy\AbstractPolicy;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;
use KaririCode\Contract\Security\Identity;

final readonly class LaneIdentity implements Identity
{
    /** @var array<string, mixed> */
    public array $claims;

    /** @var list<string> */
    public array $scopes;

    /** @param list<string> $roles */
    public function __construct(public string $subject, public array $roles = [])
    {
        $this->claims = ['sub' => $subject];
        $this->scopes = [];
    }

    public function hasRole(string $role): bool
    {
        return in_array($role, $this->roles, true);
    }

    public function hasScope(string $scope): bool
    {
        return false;
    }

    public function hasAnyRole(string ...$roles): bool
    {
        return array_any($roles, $this->hasRole(...));
    }

    public function hasAllScopes(string ...$scopes): bool
    {
        return $scopes === [];
    }

    public function claim(string $key, mixed $default = null): mixed
    {
        return array_key_exists($key, $this->claims) ? $this->claims[$key] : $default;
    }

    public function isAnonymous(): bool
    {
        return false;
    }
}

final class LaneAudit implements AuthorizationAuditLogger
{
    public int $decisions = 0;

    public function recordDecision(AuthorizationContext $context, AuthorizationResult $result): void
    {
        ++$this->decisions;
    }

    public function recordBypass(AuthorizationContext $context, AuthorizationResult $result, string $bypassRole): void
    {
        ++$this->decisions;
    }
}

final class LanePostPolicy extends AbstractPolicy
{
    public function policyName(): string
    {
        return 'LanePostPolicy';
    }

    public function appliesTo(AuthorizationContext $context): bool
    {
        return 'post' === $context->resource?->type;
    }

    protected function evaluateAction(AuthorizationContext $context): AuthorizationResult
    {
        return match ($context->action) {
            'post.update' => $context->attribute('authorId') === $context->identity->claim('sub')
                ? $this->granted('The author may update.', $context)
                : $this->denied('Only the author may update.', $context),
            default => $this->abstain($context),
        };
    }
}
