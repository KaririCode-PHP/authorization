<?php

declare(strict_types=1);

namespace KaririCode\Authorization\ValueObject;

use KaririCode\Authorization\Exception\InvalidConfigurationException;

// ── PolicyDescriptor ValueObject ─────────────────────────────────────

/**
 * Read-only description of one policy registration, for introspection
 * tools and documentation.
 *
 * Preconditions: a non-empty policy name (7360) and resource type (7352);
 * global policies use PolicyDescriptor::GLOBAL.
 *
 * Thread-safety: immutable value object; share freely.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\ValueObject\PolicyDescriptor;
 *
 * $descriptor = new PolicyDescriptor('InvoicePolicy', 'invoice', ['invoice.approve']);
 *
 * assert($descriptor->governs('invoice.approve'));
 * assert(!$descriptor->governs('invoice.delete'));
 * ```
 *
 * References: ADR-001.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class PolicyDescriptor
{
    /** What descriptors() shows as the type of a global policy; not a key for withTypePolicy(). */
    public const string GLOBAL = '*';

    /**
     * @param string       $policyName   Canonical policy name (matches `Policy::policyName()`)
     * @param string       $resourceType Resource type key; `'*'` for global policies
     * @param list<string> $actions      Known governed actions; empty = dynamic applicability
     * @param string       $description  Human-readable description for admin UIs
     * @param bool         $isDefault    Whether this is the default policy for its resource type
     */
    public function __construct(
        public string $policyName,
        public string $resourceType,
        public array $actions = [],
        public string $description = '',
        public bool $isDefault = false,
    ) {
        if ('' === $this->policyName) {
            throw InvalidConfigurationException::emptyPolicyName();
        }
        if ('' === $this->resourceType) {
            throw InvalidConfigurationException::emptyResourceType();
        }
    }

    /**
     * Whether this policy governs the given action.
     *
     * Returns true when `$actions` is empty (dynamic applicability) or
     * when the action is explicitly listed.
     */
    public function governs(string $action): bool
    {
        return [] === $this->actions || \in_array($action, $this->actions, true);
    }
}
