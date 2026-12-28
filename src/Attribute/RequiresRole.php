<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Attribute;

use KaririCode\Authorization\Exception\InvalidConfigurationException;

// ── Requires Role Attribute ──────────────────────────────────────────
// Metadata only — enforced by the host's authorization middleware.

/**
 * Declares the role(s) a handler requires. It is metadata: nothing in this
 * package reads it, so it protects nothing until a middleware of your
 * application checks it. Check it with RoleHierarchy::satisfies(), so that
 * inherited roles count ("admin" satisfies a requirement for "editor");
 * prefer #[RequiresPermission] for fine-grained checks.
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
 * ```php
 * use KaririCode\Authorization\Attribute\RequiresRole;
 *
 * class InvoiceController
 * {
 *     #[RequiresRole(['accountant', 'manager'])]
 *     public function approve(): void {}
 * }
 *
 * $method = new ReflectionMethod(InvoiceController::class, 'approve');
 * $required = $method->getAttributes(RequiresRole::class)[0]->newInstance();
 *
 * assert($required->roles === ['accountant', 'manager'] && !$required->requireAll);
 * ```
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
