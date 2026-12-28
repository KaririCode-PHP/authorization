<?php

declare(strict_types=1);

namespace KaririCode\Authorization\ValueObject;

use KaririCode\Authorization\Enum\Decision;

// ── AuthorizationResult ValueObject ──────────────────────────────────

/**
 * The verdict of a policy, a composite or the pipeline, with the evidence
 * needed to audit it.
 *
 * Preconditions: reason and policyName are internal audit data — never render
 * them to the requester (OWASP ASVS 5.0 16.5.1). A denial is an expected
 * outcome, mapped by the edge to its transport. Whether a grant came from the
 * bypass is not a property of the result: a flag on a public value object
 * could be forged by any policy (ADR-005).
 *
 * Thread-safety: immutable value object; share freely.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\ValueObject\AuthorizationResult;
 *
 * $result = AuthorizationResult::denied('Only the owner may delete.', 'PostOwnership');
 *
 * assert(!$result->isGranted() && $result->isDenied());
 * assert($result->policyName === 'PostOwnership');
 * ```
 *
 * References: Spec V4.3.3 §8 (result objects), E-040 (query methods, no
 * hooks); ADR-004.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class AuthorizationResult
{
    private const string DEFAULT_ABSTAIN_REASON = 'No verdict; deferring to the next authorization layer.';

    /**
     * @param string|null $policyName Deciding policy; null for RBAC, ACL or the implicit deny
     */
    public function __construct(
        public Decision $decision,
        public string $reason,
        public \DateTimeImmutable $evaluatedAt,
        public ?string $policyName = null,
        public string $action = '',
        public string $resourceType = '',
    ) {}

    // ── Factories ────────────────────────────────────────────────────────

    public static function granted(
        string $reason,
        ?string $policyName = null,
        string $action = '',
        string $resourceType = '',
    ): self {
        return new self(
            decision: Decision::Granted,
            reason: $reason,
            evaluatedAt: new \DateTimeImmutable(),
            policyName: $policyName,
            action: $action,
            resourceType: $resourceType,
        );
    }

    public static function denied(
        string $reason,
        ?string $policyName = null,
        string $action = '',
        string $resourceType = '',
    ): self {
        return new self(
            decision: Decision::Denied,
            reason: $reason,
            evaluatedAt: new \DateTimeImmutable(),
            policyName: $policyName,
            action: $action,
            resourceType: $resourceType,
        );
    }

    /** No opinion. Never use as a soft deny — see `Decision::Abstain`. */
    public static function abstain(
        ?string $policyName = null,
        string $action = '',
        string $resourceType = '',
        string $reason = self::DEFAULT_ABSTAIN_REASON,
    ): self {
        return new self(
            decision: Decision::Abstain,
            reason: $reason,
            evaluatedAt: new \DateTimeImmutable(),
            policyName: $policyName,
            action: $action,
            resourceType: $resourceType,
        );
    }

    /** Closed-world default of the pipeline's final stage — not for policies. */
    public static function implicitDeny(string $action = '', string $resourceType = ''): self
    {
        return self::denied(
            reason: 'No policy, role or ACL entry granted access (closed-world default deny).',
            action: $action,
            resourceType: $resourceType,
        );
    }

    /** Grant issued by the opt-in role bypass (ADR-006). */
    public static function bypassGranted(string $bypassRole, string $action = '', string $resourceType = ''): self
    {
        return self::granted(
            reason: \sprintf('Role bypass via "%s".', $bypassRole),
            policyName: \sprintf('role_bypass[%s]', $bypassRole),
            action: $action,
            resourceType: $resourceType,
        );
    }

    // ── Queries ──────────────────────────────────────────────────────────

    public function isGranted(): bool
    {
        return $this->decision->isGranted();
    }

    public function isDenied(): bool
    {
        return $this->decision->isDenied();
    }
}
