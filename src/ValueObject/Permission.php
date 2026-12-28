<?php

declare(strict_types=1);

namespace KaririCode\Authorization\ValueObject;

use KaririCode\Authorization\Exception\InvalidConfigurationException;

// ── Permission ValueObject ───────────────────────────────────────────

/**
 * A named capability in {scope}.{action} dot-notation — the unit RBAC grants
 * and #[RequiresPermission] demands.
 *
 * Preconditions: at least two non-empty dot-separated segments
 * (InvalidConfigurationException 7358 otherwise); the scope is the first
 * segment, so it can never disagree with the name. Equality is by name.
 *
 * Thread-safety: immutable value object; share freely.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\ValueObject\Permission;
 *
 * $permission = Permission::of('post.publish', 'Publish any post');
 *
 * assert($permission->scope === 'post' && $permission->inScope('post'));
 * assert($permission->equals(Permission::of('post.publish')));
 * ```
 *
 * References: ANSI/INCITS 359-2004; Spec V4.3.3 §6.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class Permission
{
    public string $scope;

    /**
     * @throws InvalidConfigurationException When `$name` is not valid dot-notation
     */
    public function __construct(
        public string $name,
        public string $description = '',
    ) {
        $segments = \explode('.', $this->name);
        if (\count($segments) < 2 || \in_array('', $segments, true)) {
            throw InvalidConfigurationException::malformedPermission($this->name);
        }
        $this->scope = $segments[0];
    }

    public static function of(string $name, string $description = ''): self
    {
        return new self($name, $description);
    }

    public function inScope(string $scope): bool
    {
        return $this->scope === $scope;
    }

    public function equals(self $other): bool
    {
        return $this->name === $other->name;
    }
}
