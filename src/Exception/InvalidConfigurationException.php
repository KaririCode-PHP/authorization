<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Exception;

use KaririCode\Exception\ConfigurationException as ConfigurationFailure;

// ── Invalid Configuration (7350–7369) ────────────────────────────────

/**
 * The component was configured inconsistently: empty names, duplicate
 * policy names, role cycles, empty requirement lists. Family Configuration
 * (HTTP 500), raised at bootstrap or when an attribute is instantiated.
 *
 * Preconditions: codes 7350–7360, one per factory; messages may name
 * code-defined identifiers (policy, role or permission names) but never
 * request data (E-047).
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     new RoleHierarchy(['a' => ['b'], 'b' => ['a']]); // throws InvalidConfigurationException 7356
 *
 * References: Spec V4.3.3 §8.4, §8.5 (fail fast).
 *
 * @since 4.0.0
 *
 * @api
 */
final class InvalidConfigurationException extends ConfigurationFailure
{
    private function __construct(AzCode $code, string $message)
    {
        parent::__construct(errorCode: $code, message: $message);
    }

    public static function emptyBypassRole(): self
    {
        return new self(AzCode::EmptyBypassRole, 'The bypass role must be null (bypass disabled) or a non-empty role name.');
    }

    public static function duplicatePolicyName(string $policyName): self
    {
        return new self(AzCode::DuplicatePolicyName, \sprintf('A different policy is already registered as "%s"; policy names must be unique.', $policyName));
    }

    public static function emptyResourceType(): self
    {
        return new self(AzCode::EmptyResourceType, 'A resource type key must not be empty; use PolicyDescriptor::GLOBAL for global policies.');
    }

    public static function emptyComposite(): self
    {
        return new self(AzCode::EmptyComposite, 'A composite policy requires at least one delegate policy.');
    }

    public static function emptyRoleName(): self
    {
        return new self(AzCode::EmptyRoleName, 'Role names must not be empty.');
    }

    public static function selfInheritance(string $role): self
    {
        return new self(AzCode::SelfInheritance, \sprintf('Role "%s" cannot inherit from itself.', $role));
    }

    /**
     * @param list<string> $path
     */
    public static function roleCycle(array $path): self
    {
        return new self(AzCode::RoleCycle, \sprintf('The role hierarchy contains a cycle: %s.', \implode(' -> ', $path)));
    }

    public static function emptyRequirement(string $attribute): self
    {
        return new self(AzCode::EmptyRequirement, \sprintf('#[%s] requires at least one non-empty name; an empty requirement would pass vacuously.', $attribute));
    }

    public static function malformedPermission(string $name): self
    {
        return new self(AzCode::MalformedPermission, \sprintf('Permission "%s" must be dot-notation with non-empty segments, e.g. "post.create".', $name));
    }

    public static function emptyAclSubject(): self
    {
        return new self(AzCode::EmptyAclSubject, 'An ACL entry must name the subject it applies to.');
    }

    public static function emptyPolicyName(): self
    {
        return new self(AzCode::EmptyPolicyName, 'A policy name must not be empty.');
    }
}
