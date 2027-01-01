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
 * Preconditions: codes 7350–7360, one per factory; each message states its
 * rule and repeats no rejected value: the policy name, the role, the cycle,
 * the permission and the attribute are typed data (Specification 4.8.1 §8.4,
 * E-047; ADR-011).
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Core\RoleHierarchy;
 * use KaririCode\Authorization\Exception\AzCode;
 * use KaririCode\Authorization\Exception\InvalidConfigurationException;
 *
 * try {
 *     new RoleHierarchy(['admin' => ['editor'], 'editor' => ['admin']]);
 * } catch (InvalidConfigurationException $refused) {
 *     assert($refused->errorCode === AzCode::RoleCycle && $refused->cycle !== []);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: Spec V4.3.3 §8.4, §8.5 (fail fast).
 *
 * @since 4.0.0
 *
 * @api
 */
final class InvalidConfigurationException extends ConfigurationFailure
{
    /** The policy name registered twice. */
    public private(set) ?string $policyName = null;

    /** The role that inherits from itself. */
    public private(set) ?string $role = null;

    /**
     * The roles of a cycle in the hierarchy, from the first back to it.
     *
     * @var list<string>
     */
    public private(set) array $cycle = [];

    /** The attribute with an empty requirement: RequiresRole, RequiresScope… */
    public private(set) ?string $attribute = null;

    /** The permission that is not dot-notation. */
    public private(set) ?string $permission = null;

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
        $duplicate             = new self(AzCode::DuplicatePolicyName, 'A different policy is already registered under the same name; policy names must be unique.');
        $duplicate->policyName = $policyName;

        return $duplicate;
    }

    public static function emptyResourceType(): self
    {
        return new self(AzCode::EmptyResourceType, 'A resource type key must not be empty; register a policy for every type with withGlobalPolicy().');
    }

    public static function wildcardResourceType(): self
    {
        return new self(AzCode::WildcardResourceType, "'*' is not a resource type and matches none; register a policy for every type with withGlobalPolicy().");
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
        $invalid       = new self(AzCode::SelfInheritance, 'A role cannot inherit from itself.');
        $invalid->role = $role;

        return $invalid;
    }

    /**
     * @param list<string> $path
     */
    public static function roleCycle(array $path): self
    {
        $cycle        = new self(AzCode::RoleCycle, 'The role hierarchy contains a cycle.');
        $cycle->cycle = $path;

        return $cycle;
    }

    public static function emptyRequirement(string $attribute): self
    {
        $empty            = new self(AzCode::EmptyRequirement, 'An authorization attribute requires at least one non-empty name; an empty requirement would pass vacuously.');
        $empty->attribute = $attribute;

        return $empty;
    }

    public static function malformedPermission(string $name): self
    {
        $malformed             = new self(AzCode::MalformedPermission, 'A permission must be dot-notation with non-empty segments, e.g. "post.create".');
        $malformed->permission = $name;

        return $malformed;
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
