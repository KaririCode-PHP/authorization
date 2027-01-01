<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Core;

use KaririCode\Authorization\Contract\Policy;
use KaririCode\Authorization\Contract\PolicyProvider;
use KaririCode\Authorization\Exception\InvalidConfigurationException;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\PolicyDescriptor;

// ── Policy Registry ──────────────────────────────────────────────────

/**
 * Immutable catalogue mapping resource types to the policies that govern
 * them, plus global policies applied to every context.
 *
 * Preconditions: policy names are unique across the registry
 * (InvalidConfigurationException 7351), because findByName() looks one up by
 * its name; the same instance may serve several types. Resource type keys are
 * non-empty (7352) and match exactly: `'*'` is no wildcard and is refused
 * (7361), so register a rule for every type with withGlobalPolicy(). Resolution
 * order: type-specific first, then global; a policy registered both ways is
 * evaluated once.
 *
 * Thread-safety: immutable; with*() return a new registry, so a shared
 * instance never changes mid-request (ARFA 1.3 P1).
 *
 * Side effects: none; resolveForContext() calls Policy::appliesTo().
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Core\Policy\AlwaysDenyPolicy;
 * use KaririCode\Authorization\Core\Policy\AlwaysGrantPolicy;
 * use KaririCode\Authorization\Core\PolicyRegistry;
 *
 * $empty = new PolicyRegistry();
 * $registry = $empty
 *     ->withTypePolicy('post', new AlwaysGrantPolicy())
 *     ->withGlobalPolicy(new AlwaysDenyPolicy());
 *
 * assert($registry->hasType('post') && count($registry) === 2);
 * assert(count($empty) === 0);   // every with*() returns a new registry
 * ```
 *
 * References: ARFA 1.3 P1; Spec V4.3.3 §12; ADR-001.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class PolicyRegistry implements PolicyProvider, \Countable
{
    /** @var array<array-key, list<Policy>> PHP makes a numeric type, such as '42', an integer key */
    private array $byType;

    /** @var list<Policy> */
    private array $global;

    /** @var array<string, Policy> */
    private array $byName;

    /**
     * @param array<array-key, list<Policy>> $byType Policies keyed by `ResourceIdentifier::$type`
     * @param list<Policy>                   $global Policies applied to every context
     *
     * @throws InvalidConfigurationException On an empty resource type, on `'*'` or on a policy-name collision
     */
    public function __construct(array $byType = [], array $global = [])
    {
        $byName = [];

        foreach ($byType as $resourceType => $policies) {
            if ('' === $resourceType) {
                throw InvalidConfigurationException::emptyResourceType();
            }
            if (PolicyDescriptor::GLOBAL === $resourceType) {
                throw InvalidConfigurationException::wildcardResourceType();
            }
            foreach ($policies as $policy) {
                $byName = self::indexed($byName, $policy);
            }
        }
        foreach ($global as $policy) {
            $byName = self::indexed($byName, $policy);
        }

        $this->byType = $byType;
        $this->global = $global;
        $this->byName = $byName;
    }

    public function withTypePolicy(string $resourceType, Policy $policy): self
    {
        $byType                  = $this->byType;
        $byType[$resourceType][] = $policy;

        return new self($byType, $this->global);
    }

    public function withGlobalPolicy(Policy $policy): self
    {
        return new self($this->byType, [...$this->global, $policy]);
    }

    #[\Override]
    public function resolveForContext(AuthorizationContext $context): array
    {
        $candidates = [...($this->byType[$context->resource->type ?? ''] ?? []), ...$this->global];

        $unique = [];
        foreach ($candidates as $policy) {
            $unique[\spl_object_id($policy)] ??= $policy;
        }

        return \array_values(\array_filter($unique, static fn(Policy $p): bool => $p->appliesTo($context)));
    }

    #[\Override]
    public function findByName(string $policyName): ?Policy
    {
        return $this->byName[$policyName] ?? null;
    }

    #[\Override]
    public function descriptors(): array
    {
        $descriptors = [];
        foreach ($this->byType as $resourceType => $policies) {
            foreach ($policies as $policy) {
                $descriptors[] = new PolicyDescriptor($policy->policyName(), (string) $resourceType);
            }
        }
        foreach ($this->global as $policy) {
            $descriptors[] = new PolicyDescriptor($policy->policyName(), PolicyDescriptor::GLOBAL);
        }

        return $descriptors;
    }

    public function hasType(string $resourceType): bool
    {
        return isset($this->byType[$resourceType]);
    }

    /** Number of distinct registered policies. */
    #[\Override]
    public function count(): int
    {
        return \count($this->byName);
    }

    /**
     * @param array<string, Policy> $byName
     *
     * @return array<string, Policy>
     */
    private static function indexed(array $byName, Policy $policy): array
    {
        $name     = $policy->policyName();
        $existing = $byName[$name] ?? null;

        if (null !== $existing && $existing !== $policy) {
            throw InvalidConfigurationException::duplicatePolicyName($name);
        }
        $byName[$name] = $policy;

        return $byName;
    }
}
