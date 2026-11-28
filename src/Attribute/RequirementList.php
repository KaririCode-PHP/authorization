<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Attribute;

use KaririCode\Authorization\Exception\InvalidConfigurationException;

// ── Requirement List ─────────────────────────────────────────────────

/**
 * Normalises the names carried by the requirement attributes: one name or a
 * list becomes a non-empty list of non-empty names.
 *
 * @internal Shared by #[RequiresPermission], #[RequiresRole] and
 * #[RequiresScope].
 *
 * Preconditions: names are non-blank strings; otherwise
 * InvalidConfigurationException 7357, raised when the attribute is
 * instantiated (fail fast).
 *
 * Thread-safety: stateless.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     RequirementList::from('post.create', 'RequiresPermission'); // ['post.create']
 *
 * References: Spec V4.3.3 §8.5 (fail fast); OWASP Top 10:2025 A10.
 *
 * @since 4.0.0
 */
final class RequirementList
{
    private function __construct() {}

    /**
     * @param string|list<string> $names
     *
     * @return non-empty-list<string>
     *
     * @throws InvalidConfigurationException
     */
    public static function from(string|array $names, string $attribute): array
    {
        $list = \is_string($names) ? [$names] : $names;

        if ([] === $list || \array_any($list, static fn(string $name): bool => '' === \trim($name))) {
            throw InvalidConfigurationException::emptyRequirement($attribute);
        }

        return $list;
    }
}
