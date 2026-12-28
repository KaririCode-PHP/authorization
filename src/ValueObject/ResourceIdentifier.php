<?php

declare(strict_types=1);

namespace KaririCode\Authorization\ValueObject;

use KaririCode\Authorization\Contract\ResourceOwner;
use KaririCode\Authorization\Exception\InvalidContextException;

// ── ResourceIdentifier ValueObject ───────────────────────────────────

/**
 * Typed reference to the protected resource: the type selects the policies,
 * the id selects the instance.
 *
 * Preconditions: the type is non-empty and contains no "#", the separator of
 * the "type#id" form, so parse(toString()) round-trips
 * (InvalidContextException 7341 otherwise); an empty id is a class-level
 * check.
 *
 * Thread-safety: immutable value object; share freely.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\ValueObject\ResourceIdentifier;
 *
 * $invoice = ResourceIdentifier::parse('invoice#42');
 *
 * assert($invoice->equals(ResourceIdentifier::of('invoice', '42')));
 * assert(!ResourceIdentifier::classLevel('invoice')->isInstanceLevel());
 * ```
 *
 * References: Spec V4.3.3 §6 (illegal states unrepresentable); ADR-003.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class ResourceIdentifier
{
    public const string SEPARATOR = '#';

    /**
     * @throws InvalidContextException On an empty type or a type containing "#"
     */
    public function __construct(
        public string $type,
        public string $id = '',
    ) {
        if ('' === $this->type || \str_contains($this->type, self::SEPARATOR)) {
            throw InvalidContextException::malformedResource();
        }
    }

    public static function of(string $type, string $id): self
    {
        return new self($type, $id);
    }

    public static function classLevel(string $type): self
    {
        return new self($type);
    }

    /** "type" → class level; "type#id" → instance level. */
    public static function parse(string $reference): self
    {
        [$type, $id] = \array_pad(\explode(self::SEPARATOR, $reference, 2), 2, '');

        return new self($type, $id);
    }

    public static function fromOwner(ResourceOwner $owner): self
    {
        return new self($owner->resourceType, $owner->resourceId);
    }

    public function isInstanceLevel(): bool
    {
        return '' !== $this->id;
    }

    public function equals(self $other): bool
    {
        return $this->type === $other->type && $this->id === $other->id;
    }

    public function toString(): string
    {
        return $this->isInstanceLevel() ? $this->type . self::SEPARATOR . $this->id : $this->type;
    }
}
