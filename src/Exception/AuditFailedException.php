<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Exception;

use KaririCode\Contract\Exception\Runtime;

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
 *     catch (AuditFailedException $e) { $alerts->page('authz audit down', ['sinks' => count($e->failures)]); }
 *
 * References: OWASP ASVS 5.0 16.5.3; NIST SP 800-53 AU-5; ADR-005.
 *
 * @since 4.0.0
 */
final class AuditFailedException extends AuthorizationException implements Runtime
{
    public const int SINK_FAILED = 7330;

    /**
     * @param non-empty-list<\Throwable> $failures
     */
    private function __construct(public readonly array $failures)
    {
        parent::__construct(
            message: \sprintf('Authorization audit failed in %d sink(s); decision withheld.', \count($failures)),
            errorCode: self::SINK_FAILED,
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
