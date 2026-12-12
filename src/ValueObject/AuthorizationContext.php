<?php

declare(strict_types=1);

namespace KaririCode\Authorization\ValueObject;

use KaririCode\Authorization\Exception\InvalidContextException;
use KaririCode\Contract\Security\Identity;

// ── AuthorizationContext ValueObject ─────────────────────────────────

/**
 * Everything a policy may inspect to decide one request: who (identity),
 * what (action), on which resource, under which circumstances (attributes)
 * and when.
 *
 * Preconditions: the identity may be anonymous (isAnonymous()), never null.
 * The action is non-empty (InvalidContextException 7340). Attributes are
 * trusted server-side facts — never raw client input (OWASP ASVS 5.0 8.3.1);
 * attribute() returns an explicit null as null, like Identity::claim().
 * requestedAt is the single evaluation instant of the pipeline;
 * correlationId links records of one request (ARFA 1.3 P5).
 *
 * Thread-safety: immutable value object; share freely.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $context = new AuthorizationContext(
 *         identity: $identity,
 *         action: 'post.edit',
 *         resource: ResourceIdentifier::of('post', $postId),
 *         attributes: ['ownerId' => $post->authorId],
 *     );
 *
 * References: OWASP ASVS 5.0 8.3.1; ARFA 1.3 P1, P5.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class AuthorizationContext
{
    /**
     * @param array<string, mixed> $attributes
     *
     * @throws InvalidContextException When `$action` is empty
     */
    public function __construct(
        public Identity $identity,
        public string $action,
        public ?ResourceIdentifier $resource = null,
        public array $attributes = [],
        public \DateTimeImmutable $requestedAt = new \DateTimeImmutable(),
        public string $correlationId = '',
    ) {
        if ('' === $this->action) {
            throw InvalidContextException::emptyAction();
        }
    }

    public function hasAttribute(string $key): bool
    {
        return \array_key_exists($key, $this->attributes);
    }

    /**
     * An attribute explicitly set to null returns null — `$default` is used
     * only when the key is absent (an unknown owner differs from no owner),
     * the same rule as `Identity::claim()`.
     */
    public function attribute(string $key, mixed $default = null): mixed
    {
        return $this->hasAttribute($key) ? $this->attributes[$key] : $default;
    }
}
