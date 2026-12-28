<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Integration;

// ── Cache Bridge ─────────────────────────────────────────────────────
// Closure-injected adapter to KaririCode\Cache (or any PSR-16 pool) —
// no cache types are imported (principle 16, zero external dependencies).

/**
 * Read-through cache for permission sets, role resolutions and ACL entries,
 * adapting any cache through closures (no cache type is imported).
 *
 * Preconditions: get returns null on a miss, so null values are never cached.
 * Cached grants delay revocation: keep TTLs short and evict on change (OWASP
 * ASVS 5.0 8.3.2); scope keys by tenant, e.g. authz:perms:{tenant}:{subject}
 * (8.4.1). get() mirrors PSR-16 and returns the default on a miss.
 *
 * Thread-safety: immutable; concurrency is that of the injected cache.
 *
 * Side effects: reads and writes the injected cache.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Integration\CacheBridge;
 *
 * $items = [];
 * $cache = new CacheBridge(
 *     get: function (string $key) use (&$items): mixed { return $items[$key] ?? null; },
 *     set: function (string $key, mixed $value, int $ttl) use (&$items): void {
 *         $items[$key] = $value;
 *     },
 *     delete: function (string $key) use (&$items): void { unset($items[$key]); },
 * );
 * $cache->remember('authz:perms:user-7', 300, fn () => ['post.edit']);
 *
 * assert($cache->get('authz:perms:user-7') === ['post.edit']);
 * $cache->delete('authz:perms:user-7');   // evict when a role changes
 * assert($cache->get('authz:perms:user-7') === null);
 * ```
 *
 * References: PHP-FIG PSR-16; OWASP ASVS 5.0 8.3.2, 8.4.1.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class CacheBridge
{
    private \Closure $get;

    private \Closure $set;

    private \Closure $delete;

    /**
     * @param callable(string): mixed            $get    Value or null on a miss
     * @param callable(string, mixed, int): mixed $set    Store with a TTL in seconds
     * @param callable(string): mixed            $delete Evict a key
     */
    public function __construct(callable $get, callable $set, callable $delete)
    {
        $this->get    = $get(...);
        $this->set    = $set(...);
        $this->delete = $delete(...);
    }

    public function get(string $key, mixed $default = null): mixed
    {
        return ($this->get)($key) ?? $default;
    }

    public function set(string $key, mixed $value, int $ttlSeconds): void
    {
        ($this->set)($key, $value, $ttlSeconds);
    }

    public function delete(string $key): void
    {
        ($this->delete)($key);
    }

    /**
     * One read decides hit or miss (no check-then-get race); on a miss the
     * value is computed, stored and returned.
     *
     * @template T
     *
     * @param callable(): T $compute
     *
     * @return T
     */
    public function remember(string $key, int $ttlSeconds, callable $compute): mixed
    {
        /** @var T|null $cached the key only ever holds what `$compute` produced; PSR-16's get() returns mixed, and no tool can tie a cached value's type to its key (E-077) */
        $cached = ($this->get)($key);
        if (null !== $cached) {
            return $cached;
        }

        $value = $compute();
        $this->set(key: $key, value: $value, ttlSeconds: $ttlSeconds);

        return $value;
    }
}
