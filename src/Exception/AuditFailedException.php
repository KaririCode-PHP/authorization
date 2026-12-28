<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Exception;

use KaririCode\Exception\RuntimeException;

// ── Audit Failed (7330–7339) ─────────────────────────────────────────

/**
 * The decision could not be written to the audit trail, so it was withheld
 * (fail closed). Family Runtime (HTTP 503); alert on it.
 *
 * Preconditions: code 7330; every sink failure is kept in $failures and the
 * first one is getPrevious(), so original classes and traces survive (a
 * PDOException's string SQLSTATE included).
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Core\LayeredAuthorizer;
 * use KaririCode\Authorization\Core\PolicyRegistry;
 * use KaririCode\Authorization\Exception\AuditFailedException;
 * use KaririCode\Authorization\Integration\LoggingBridge;
 * use KaririCode\Contract\Security\Identity;
 *
 * $identity = new class implements Identity {
 *     public string $subject = 'user-7';
 *     public array $roles = ['editor'], $scopes = [], $claims = [];
 *     public function hasRole(string $role): bool { return in_array($role, $this->roles, true); }
 *     public function hasScope(string $scope): bool { return false; }
 *     public function hasAnyRole(string ...$r): bool
 *     {
 *         return array_intersect($r, $this->roles) !== [];
 *     }
 *     public function hasAllScopes(string ...$scopes): bool { return $scopes === []; }
 *     public function claim(string $k, mixed $or = null): mixed { return $this->claims[$k] ?? $or; }
 *     public function isAnonymous(): bool { return false; }
 * };
 * $audit = new LoggingBridge(
 *     info: fn () => throw new RuntimeException('log disk full'),
 *     warning: fn () => throw new RuntimeException('log disk full'),
 * );
 * $authorizer = new LayeredAuthorizer(new PolicyRegistry(), $audit);
 *
 * try {
 *     $authorizer->can($identity, 'invoice.approve');
 * } catch (AuditFailedException $refused) {
 *     assert(count($refused->failures) === 1);   // the decision is withheld
 * }
 * assert(isset($refused));
 * ```
 *
 * References: OWASP ASVS 5.0 16.5.3; NIST SP 800-53 AU-5; ADR-005.
 *
 * @since 4.0.0
 *
 * @api
 */
final class AuditFailedException extends RuntimeException
{
    /**
     * @param non-empty-list<\Throwable> $failures
     */
    private function __construct(public readonly array $failures)
    {
        parent::__construct(
            message: \sprintf('Authorization audit failed in %d sink(s); decision withheld.', \count($failures)),
            errorCode: AzCode::AuditSinkFailed,
            previous: $failures[0],
        );
    }

    /**
     * @param non-empty-list<\Throwable> $failures
     */
    public static function fromFailures(array $failures): self
    {
        return new self($failures);
    }
}
