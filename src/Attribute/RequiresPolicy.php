<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Attribute;

use KaririCode\Authorization\Exception\InvalidConfigurationException;

// ── Requires Policy Attribute ────────────────────────────────────────

/**
 * Declares the named policy a handler requires, whatever the resource type.
 * It is metadata: nothing in this package reads it, so it protects nothing
 * until a middleware of your application evaluates it.
 *
 * Preconditions: a non-empty policy name (InvalidConfigurationException 7360
 * otherwise). Your middleware resolves it with PolicyProvider::findByName()
 * and must refuse the request when that returns null, for example with
 * PolicyNotFoundException::byName().
 *
 * Thread-safety: immutable attribute value.
 *
 * Side effects: none; read through reflection by the host's middleware.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Attribute\RequiresPolicy;
 *
 * class InvoiceController
 * {
 *     #[RequiresPolicy('InvoicePolicy', action: 'invoice.approve')]
 *     public function approve(): void {}
 * }
 *
 * $method = new ReflectionMethod(InvoiceController::class, 'approve');
 * $required = $method->getAttributes(RequiresPolicy::class)[0]->newInstance();
 *
 * assert($required->policyName === 'InvoicePolicy' && $required->action === 'invoice.approve');
 * ```
 *
 * References: Spec V4.3.3 §9.3 (find() returns null, E-036).
 *
 * @since 4.0.0
 *
 * @api
 */
#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD)]
final readonly class RequiresPolicy
{
    /**
     * @param string $policyName Canonical policy name matching `Policy::policyName()` return value
     * @param string $action     Optional action override; if empty, the middleware derives it from the request
     */
    public function __construct(
        public string $policyName,
        public string $action = '',
    ) {
        if ('' === $this->policyName) {
            throw InvalidConfigurationException::emptyPolicyName();
        }
    }
}
