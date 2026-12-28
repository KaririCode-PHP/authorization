<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Attribute;

use KaririCode\Authorization\Exception\InvalidConfigurationException;

// ── Requires Permission Attribute ────────────────────────────────────
// Metadata only — enforced by the host's authorization middleware.

/**
 * Declares the permission(s) a handler requires. It is metadata: nothing in
 * this package reads it, so it protects nothing until a middleware of your
 * application checks it with Authorizer::can() before the handler runs.
 *
 * Preconditions: at least one non-empty permission name. An empty set would
 * make requireAll vacuously true (fail open) and is rejected with
 * InvalidConfigurationException 7357 when the attribute is instantiated.
 *
 * Thread-safety: immutable attribute value.
 *
 * Side effects: none; read through reflection by the host's middleware.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Attribute\RequiresPermission;
 *
 * class InvoiceController
 * {
 *     #[RequiresPermission(['invoice.delete', 'billing.manage'], requireAll: true)]
 *     public function destroy(): void {}
 * }
 *
 * $method = new ReflectionMethod(InvoiceController::class, 'destroy');
 * $required = $method->getAttributes(RequiresPermission::class)[0]->newInstance();
 *
 * assert($required->permissions === ['invoice.delete', 'billing.manage'] && $required->requireAll);
 * ```
 *
 * References: OWASP ASVS 5.0 8.2.1; Spec V4.3.3 §30 (attributes as
 * metadata).
 *
 * @since 4.0.0
 *
 * @api
 */
#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD)]
final readonly class RequiresPermission
{
    /** @var list<string> */
    public array $permissions;

    /**
     * @param string|list<string> $permissions Dot-notation permission name(s)
     * @param bool                $requireAll  true: all required (AND); false: any suffices (OR)
     *
     * @throws InvalidConfigurationException On an empty set or an empty name
     */
    public function __construct(string|array $permissions, public bool $requireAll = false)
    {
        $this->permissions = RequirementList::from($permissions, 'RequiresPermission');
    }
}
