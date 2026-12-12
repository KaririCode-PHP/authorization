<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Attribute;

use KaririCode\Authorization\Exception\InvalidConfigurationException;

// ── Requires Role Attribute ──────────────────────────────────────────
// Metadata only — enforced by the host's authorization middleware.

/**
 * Declares the role(s) a handler requires. Middleware evaluates it with
 * RoleHierarchy::satisfies(), so inherited roles count ("admin" satisfies a
 * requirement for "editor"); prefer #[RequiresPermission] for fine-grained
 * checks.
 *
 * Preconditions: at least one non-empty role name (7357 otherwise); an empty
 * set with requireAll would pass vacuously.
 *
 * Thread-safety: immutable attribute value.
 *
 * Side effects: none; read through reflection by the host's middleware.
 *
 * Example:
 *
 *     #[RequiresRole(['editor', 'moderator'])]
 *     public function publish(Request $request, string $id): Response {}
 *
 * References: ANSI/INCITS 359-2004 (hierarchical RBAC); Spec V4.3.3 §30.
 *
 * @since 4.0.0
 *
 * @api
 */
#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD)]
final readonly class RequiresRole
{
    /** @var list<string> */
    public array $roles;

    /**
     * @param string|list<string> $roles      Role name(s)
     * @param bool                $requireAll true: all required (AND); false: any suffices (OR)
     *
     * @throws InvalidConfigurationException On an empty set or an empty name
     */
    public function __construct(string|array $roles, public bool $requireAll = false)
    {
        $this->roles = RequirementList::from($roles, 'RequiresRole');
    }
}
