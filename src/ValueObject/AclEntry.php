<?php

declare(strict_types=1);

namespace KaririCode\Authorization\ValueObject;

use KaririCode\Authorization\Exception\InvalidConfigurationException;

// ── AclEntry ValueObject ─────────────────────────────────────────────

/**
 * Grant of permissions to one subject on one resource, optionally until an
 * expiry instant — the finest-grained layer of the pipeline.
 *
 * Preconditions: a non-empty subject, the Identity::$subject it applies to
 * (InvalidConfigurationException 7359). grants() takes the evaluation
 * instant: an entry is valid strictly before expiresAt.
 *
 * Thread-safety: immutable value object; share freely.
 *
 * Side effects: none; the instant is passed in, never read from a clock.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\ValueObject\AclEntry;
 * use KaririCode\Authorization\ValueObject\Permission;
 * use KaririCode\Authorization\ValueObject\ResourceIdentifier;
 *
 * $entry = new AclEntry(
 *     'user-7',
 *     ResourceIdentifier::of('report', '42'),
 *     [Permission::of('report.view')],
 *     new DateTimeImmutable('2026-12-31'),
 * );
 *
 * assert($entry->grants('report.view', new DateTimeImmutable('2026-12-01')));
 * assert(!$entry->grants('report.view', new DateTimeImmutable('2027-01-01')));   // expired
 * ```
 *
 * References: OWASP ASVS 5.0 8.2.2; ADR-001.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class AclEntry
{
    /**
     * @param string                  $subject     `Identity::$subject` this entry applies to
     * @param ResourceIdentifier      $resource    The resource this entry covers
     * @param list<Permission>        $permissions Permissions explicitly granted by this entry
     * @param \DateTimeImmutable|null $expiresAt   Entry expiry (null = permanent)
     */
    public function __construct(
        public string $subject,
        public ResourceIdentifier $resource,
        public array $permissions,
        public ?\DateTimeImmutable $expiresAt = null,
    ) {
        if ('' === $this->subject) {
            throw InvalidConfigurationException::emptyAclSubject();
        }
    }

    /**
     * Whether this entry is still valid at the given time.
     *
     * Expired entries should not be loaded by `AclLoader`, but this
     * guard provides defense-in-depth against stale cache entries.
     */
    public function isValidAt(\DateTimeImmutable $at): bool
    {
        return null === $this->expiresAt || $this->expiresAt > $at;
    }

    /**
     * Whether this entry grants the named permission at the given time.
     *
     * BUG-11 fix: callers must provide the evaluation timestamp rather
     * than the method creating a new DateTimeImmutable internally.
     * Value objects must not produce side-effects — `new \DateTimeImmutable()`
     * couples the method to wall-clock time making it non-deterministic
     * and untestable.
     *
     * @param string             $permissionName Permission to check
     * @param \DateTimeImmutable $at             Evaluation timestamp
     */
    public function grants(string $permissionName, \DateTimeImmutable $at): bool
    {
        return $this->isValidAt($at)
            && \array_any(
                $this->permissions,
                fn(Permission $p) => $p->name === $permissionName,
            );
    }
}
