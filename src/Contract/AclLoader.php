<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Contract;

use KaririCode\Authorization\ValueObject\AclEntry;
use KaririCode\Authorization\ValueObject\ResourceIdentifier;
use KaririCode\Contract\Security\Identity;

// ── ACL Loader Contract ──────────────────────────────────────────────

/**
 * Source of per-subject, per-resource grants — the finest-grained layer,
 * consulted only when policies abstain and RBAC does not grant.
 *
 * Preconditions: expiry is evaluated at the caller-supplied instant $at (the
 * context's requestedAt), never at the loader's own clock; entries are keyed
 * by Identity::$subject and scoped to the tenant (OWASP ASVS 5.0 8.4.1). With
 * several token issuers, subjects must be unique across them (10.3.3).
 *
 * Thread-safety: implementations must be safe to share across requests.
 *
 * Side effects: implementations typically query a database or a cache.
 *
 * Example:
 *
 *     $allowed = $aclLoader->hasAclPermission($identity, ResourceIdentifier::of('report', '7'), 'report.view', $context->requestedAt);
 *
 * References: OWASP ASVS 5.0 8.2.2, 8.4.1, 10.3.3.
 *
 * @since 4.0.0
 *
 * @api
 */
interface AclLoader
{
    /**
     * @return list<AclEntry> Entries for the identity on the resource (expired ones may be included)
     */
    public function loadForResource(Identity $identity, ResourceIdentifier $resource): array;

    /**
     * Whether a non-expired entry at `$at` grants `$permissionName`.
     */
    public function hasAclPermission(
        Identity $identity,
        ResourceIdentifier $resource,
        string $permissionName,
        \DateTimeImmutable $at,
    ): bool;
}
