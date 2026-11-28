<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Exception;

use KaririCode\Contract\Exception\Configuration;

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
 */
final class InvalidConfigurationException extends AuthorizationException implements Configuration
{
    public const int EMPTY_BYPASS_ROLE     = 7350;
    public const int DUPLICATE_POLICY_NAME = 7351;
    public const int EMPTY_RESOURCE_TYPE   = 7352;
    public const int EMPTY_COMPOSITE       = 7353;
    public const int EMPTY_ROLE_NAME       = 7354;
    public const int SELF_INHERITANCE      = 7355;
    public const int ROLE_CYCLE            = 7356;
    public const int EMPTY_REQUIREMENT     = 7357;
    public const int MALFORMED_PERMISSION  = 7358;
    public const int EMPTY_ACL_SUBJECT     = 7359;
    public const int EMPTY_POLICY_NAME     = 7360;

    public static function emptyBypassRole(): self
    {
        return new self(
            'The bypass role must be null (bypass disabled) or a non-empty role name.',
            self::EMPTY_BYPASS_ROLE,
        );
    }

    public static function duplicatePolicyName(string $policyName): self
    {
        return new self(
            \sprintf('A different policy is already registered as "%s"; policy names must be unique.', $policyName),
            self::DUPLICATE_POLICY_NAME,
        );
    }

    public static function emptyResourceType(): self
    {
        return new self(
            'A resource type key must not be empty; use PolicyDescriptor::GLOBAL for global policies.',
            self::EMPTY_RESOURCE_TYPE,
        );
    }

    public static function emptyComposite(): self
    {
        return new self('A composite policy requires at least one delegate policy.', self::EMPTY_COMPOSITE);
    }

    public static function emptyRoleName(): self
    {
        return new self('Role names must not be empty.', self::EMPTY_ROLE_NAME);
    }

    public static function selfInheritance(string $role): self
    {
        return new self(\sprintf('Role "%s" cannot inherit from itself.', $role), self::SELF_INHERITANCE);
    }

    /**
     * @param list<string> $path
     */
    public static function roleCycle(array $path): self
    {
        return new self(\sprintf('The role hierarchy contains a cycle: %s.', \implode(' -> ', $path)), self::ROLE_CYCLE);
    }

    public static function emptyRequirement(string $attribute): self
    {
        return new self(
            \sprintf('#[%s] requires at least one non-empty name; an empty requirement would pass vacuously.', $attribute),
            self::EMPTY_REQUIREMENT,
        );
    }

    public static function malformedPermission(string $name): self
    {
        return new self(
            \sprintf('Permission "%s" must be dot-notation with non-empty segments, e.g. "post.create".', $name),
            self::MALFORMED_PERMISSION,
        );
    }

    public static function emptyAclSubject(): self
    {
        return new self('An ACL entry must name the subject it applies to.', self::EMPTY_ACL_SUBJECT);
    }

    public static function emptyPolicyName(): self
    {
        return new self('A policy name must not be empty.', self::EMPTY_POLICY_NAME);
    }
}
