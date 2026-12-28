<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Configuration;

use KaririCode\Authorization\Enum\AccessStrategy;
use KaririCode\Authorization\Exception\InvalidConfigurationException;

// ── Authorizer Configuration ─────────────────────────────────────────

/**
 * Security settings of a LayeredAuthorizer: the combining algorithm of the
 * policy stage and the optional role bypass.
 *
 * Secure defaults: DenyOverrides (XACML 3.0 C.2) and no bypass. A built-in
 * bypass role such as "superadmin" would let anyone able to create or assign
 * a role with that name — a tenant administrator in a SaaS RBAC — skip every
 * policy, cross-tenant guards included (ADR-006).
 *
 * Preconditions: bypassRole is null or a non-empty role name
 * (InvalidConfigurationException 7350 otherwise).
 *
 * Thread-safety: immutable value object; share freely.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Configuration\AuthorizerConfiguration;
 * use KaririCode\Authorization\Enum\AccessStrategy;
 *
 * $configuration = new AuthorizerConfiguration(bypassRole: 'platform-root');
 *
 * assert($configuration->strategy === AccessStrategy::DenyOverrides);
 * assert($configuration->bypassRole === 'platform-root');
 * ```
 *
 * References: Spec V4.3.3 §8.3 (fail closed); OWASP ASVS 5.0 8.4.1; ADR-006.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class AuthorizerConfiguration
{
    /**
     * @param AccessStrategy $strategy   Combining algorithm for the policy stage
     * @param string|null    $bypassRole Role that skips evaluation; null disables the bypass
     *
     * @throws InvalidConfigurationException When `$bypassRole` is an empty string
     */
    public function __construct(
        public AccessStrategy $strategy = AccessStrategy::DenyOverrides,
        public ?string $bypassRole = null,
    ) {
        if ('' === $this->bypassRole) {
            throw InvalidConfigurationException::emptyBypassRole();
        }
    }
}
