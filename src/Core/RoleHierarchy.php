<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Core;

use KaririCode\Authorization\Exception\InvalidConfigurationException;

// ── Role Hierarchy ───────────────────────────────────────────────────

/**
 * Immutable directed acyclic graph of role inheritance: a role holds every
 * role it inherits, transitively.
 *
 * The pipeline never expands roles implicitly; PermissionLoader
 * implementations and role middleware call expandAll() and satisfies().
 *
 * Preconditions: validated at construction — empty names (7354),
 * self-inheritance (7355) and cycles, direct or transitive (7356), raise
 * InvalidConfigurationException; a built instance is always a DAG.
 *
 * Thread-safety: immutable; safe to share.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Core\RoleHierarchy;
 *
 * $hierarchy = new RoleHierarchy(['admin' => ['editor'], 'editor' => ['viewer']]);
 *
 * assert($hierarchy->satisfies(['admin'], 'viewer'));
 * assert(!$hierarchy->satisfies(['viewer'], 'editor'));
 * assert(in_array('viewer', $hierarchy->expand('editor'), true));
 * ```
 *
 * References: ANSI/INCITS 359-2004 (hierarchical RBAC); Symfony
 * RoleHierarchyVoter (compared).
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class RoleHierarchy
{
    private const int VISITING = 1;
    private const int VISITED  = 2;

    /** @var array<array-key, list<string>> Role → directly inherited roles */
    private array $parents;

    /**
     * @param array<array-key, list<string>> $inheritance Role → roles it inherits; PHP makes a numeric name an integer key
     *
     * @throws InvalidConfigurationException On empty names, self-inheritance or a cycle
     */
    public function __construct(array $inheritance = [])
    {
        $parents = [];
        foreach ($inheritance as $role => $inherited) {
            $role = (string) $role;
            self::assertName($role);
            $parents[$role] = [];
            foreach ($inherited as $parent) {
                self::assertName($parent);
                if ($parent === $role) {
                    throw InvalidConfigurationException::selfInheritance($role);
                }
                if (!\in_array($parent, $parents[$role], true)) {
                    $parents[$role][] = $parent;
                }
            }
        }

        $this->parents = $parents;
        $this->assertAcyclic();
    }

    /**
     * The role followed by all of its transitive ancestors, de-duplicated.
     *
     * @return list<string>
     */
    public function expand(string $role): array
    {
        return $this->expandAll([$role]);
    }

    /**
     * @param list<string> $roles
     *
     * @return list<string>
     */
    public function expandAll(array $roles): array
    {
        $collected = [];
        foreach ($roles as $role) {
            $collected = $this->collect($role, $collected);
        }

        return \array_values($collected);
    }

    /**
     * Whether holding `$heldRoles` satisfies a requirement for `$requiredRole`.
     *
     * @param list<string> $heldRoles
     */
    public function satisfies(array $heldRoles, string $requiredRole): bool
    {
        return \in_array($requiredRole, $this->expandAll($heldRoles), true);
    }

    public function isEmpty(): bool
    {
        return [] === $this->parents;
    }

    /**
     * @param array<string, string> $collected
     *
     * @return array<string, string>
     */
    private function collect(string $role, array $collected): array
    {
        if (isset($collected[$role])) {
            return $collected;
        }
        $collected[$role] = $role;
        foreach ($this->parents[$role] ?? [] as $parent) {
            $collected = $this->collect($parent, $collected);
        }

        return $collected;
    }

    private function assertAcyclic(): void
    {
        $state = [];
        foreach (\array_keys($this->parents) as $role) {
            $state = $this->visit(role: (string) $role, state: $state, path: []);
        }
    }

    /**
     * Depth-first search with three colours: linear in the size of the graph.
     *
     * @param array<string, int> $state
     * @param list<string>       $path
     *
     * @return array<string, int>
     */
    private function visit(string $role, array $state, array $path): array
    {
        $mark = $state[$role] ?? null;
        if (self::VISITED === $mark) {
            return $state;
        }
        if (self::VISITING === $mark) {
            throw InvalidConfigurationException::roleCycle([...$path, $role]);
        }

        $state[$role] = self::VISITING;
        foreach ($this->parents[$role] ?? [] as $parent) {
            $state = $this->visit(role: $parent, state: $state, path: [...$path, $role]);
        }
        $state[$role] = self::VISITED;

        return $state;
    }

    private static function assertName(string $role): void
    {
        if ('' === \trim($role)) {
            throw InvalidConfigurationException::emptyRoleName();
        }
    }
}
