<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Core;

use KaririCode\Authorization\Configuration\AuthorizerConfiguration;
use KaririCode\Authorization\Contract\AuthorizationAuditLogger;
use KaririCode\Authorization\Contract\Authorizer;
use KaririCode\Authorization\Contract\PolicyProvider;
use KaririCode\Authorization\Contract\ResourceOwner;
use KaririCode\Authorization\Core\Policy\CompositePolicy;
use KaririCode\Authorization\Exception\AuditFailedException;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;
use KaririCode\Authorization\ValueObject\ResourceIdentifier;
use KaririCode\Contract\Security\Identity;

// ── Layered Authorizer — pipeline (ADR-001) ──────────────────────────
// 1. Role bypass    — opt-in (ADR-006); audited via recordBypass()
// 2. Policies       — CompositePolicy with the configured AccessStrategy
// 3. RBAC           — FallbackLayers, only if stage 2 abstained
// 4. ACL            — FallbackLayers, only if stage 3 did not grant
// 5. Implicit deny  — closed-world default
// Every outcome is audited before it is returned; an audit failure
// withholds the decision (fail closed, ADR-005).

/**
 * Answers whether a caller may perform an action, from your policies first,
 * then roles and access entries, and records the answer before giving it.
 *
 * Preconditions: the attributes of the context are facts loaded on the
 * server, never client input (OWASP ASVS 5.0 8.3.1). It never returns
 * Abstain — the last stage turns an undecided context into a denial. Exceptions from policies and loaders
 * propagate unchanged (fail closed); the host's error handler logs them
 * (OWASP ASVS 5.0 16.3.4). The bypass never applies to anonymous identities.
 *
 * Thread-safety: stateless after construction; share one instance across
 * requests and Swoole coroutines (ARFA 1.3 P1).
 *
 * Side effects: one audit call per decision, before the result is returned;
 * an audit failure raises AuditFailedException and withholds the decision. A
 * policy or loader that throws ends the check with no audit record.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Core\LayeredAuthorizer;
 * use KaririCode\Authorization\Core\Policy\AlwaysGrantPolicy;
 * use KaririCode\Authorization\Core\PolicyRegistry;
 * use KaririCode\Authorization\Integration\LoggingBridge;
 * use KaririCode\Contract\Security\Identity;
 *
 * $identity = new class implements Identity {
 *     public string $subject = 'user-7';
 *     public array $roles = ['editor'], $scopes = [], $claims = [];
 *     public function hasRole(string $role): bool { return in_array($role, $this->roles, true); }
 *     public function hasScope(string $scope): bool { return false; }
 *     public function hasAnyRole(string ...$r): bool
 *     {
 *         return array_intersect($r, $this->roles) !== [];
 *     }
 *     public function hasAllScopes(string ...$scopes): bool { return $scopes === []; }
 *     public function claim(string $k, mixed $or = null): mixed { return $this->claims[$k] ?? $or; }
 *     public function isAnonymous(): bool { return false; }
 * };
 * $audit = new LoggingBridge(info: fn () => null, warning: fn () => null);
 * $registry = new PolicyRegistry()->withTypePolicy('post', new AlwaysGrantPolicy());
 * $authorizer = new LayeredAuthorizer(policies: $registry, audit: $audit);
 *
 * $result = $authorizer->check($identity, 'post.delete', 'post#42');
 * assert($result->isGranted() && $result->action === 'post.delete');
 * ```
 *
 * References: OASIS XACML 3.0 (decision point); ADR-001, ADR-005, ADR-006.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class LayeredAuthorizer implements Authorizer
{
    private const string POLICY_STAGE = 'PolicyStage';

    public function __construct(
        private PolicyProvider $policies,
        private AuthorizationAuditLogger $audit,
        private FallbackLayers $fallback = new FallbackLayers(),
        private AuthorizerConfiguration $configuration = new AuthorizerConfiguration(),
    ) {}

    /**
     * @throws AuditFailedException When the decision could not be audited
     */
    #[\Override]
    public function authorize(AuthorizationContext $context): AuthorizationResult
    {
        $bypassRole = $this->configuration->bypassRole;

        if (null !== $bypassRole && !$context->identity->isAnonymous() && $context->identity->hasRole($bypassRole)) {
            $result = AuthorizationResult::bypassGranted(
                bypassRole: $bypassRole,
                action: $context->action,
                resourceType: $context->resource->type ?? '',
            );
            $this->audited(fn() => $this->audit->recordBypass(context: $context, result: $result, bypassRole: $bypassRole));

            return $result;
        }

        $result = $this->decide($context);
        $this->audited(fn() => $this->audit->recordDecision($context, $result));

        return $result;
    }

    #[\Override]
    public function can(
        Identity $identity,
        string $action,
        ResourceIdentifier|ResourceOwner|string|null $resource = null,
        array $attributes = [],
    ): bool {
        return $this->check(identity: $identity, action: $action, resource: $resource, attributes: $attributes)->isGranted();
    }

    #[\Override]
    public function check(
        Identity $identity,
        string $action,
        ResourceIdentifier|ResourceOwner|string|null $resource = null,
        array $attributes = [],
    ): AuthorizationResult {
        return $this->authorize(new AuthorizationContext(
            identity: $identity,
            action: $action,
            resource: self::identify($resource),
            attributes: $attributes,
        ));
    }

    // ── Pipeline ─────────────────────────────────────────────────────────

    private function decide(AuthorizationContext $context): AuthorizationResult
    {
        $applicable = $this->policies->resolveForContext($context);

        if ([] !== $applicable) {
            $verdict = new CompositePolicy(policies: $applicable, strategy: $this->configuration->strategy, name: self::POLICY_STAGE)
                ->evaluate($context);

            if ($verdict->decision->isTerminal()) {
                return $verdict;
            }
        }

        $fallback = $this->fallback->decide($context);

        return $fallback->isGranted()
            ? $fallback
            : AuthorizationResult::implicitDeny($context->action, $context->resource->type ?? '');
    }

    /**
     * Run an audit call; any failure withholds the decision (ADR-005).
     *
     * @param \Closure(): void $record
     *
     * @throws AuditFailedException
     */
    private function audited(\Closure $record): void
    {
        try {
            $record();
        } catch (\Throwable $failure) {
            throw $failure instanceof AuditFailedException
                ? $failure
                : AuditFailedException::fromFailures([$failure]);
        }
    }

    private static function identify(ResourceIdentifier|ResourceOwner|string|null $resource): ?ResourceIdentifier
    {
        if (null === $resource || $resource instanceof ResourceIdentifier) {
            return $resource;
        }

        return $resource instanceof ResourceOwner
            ? ResourceIdentifier::fromOwner($resource)
            : ResourceIdentifier::parse($resource);
    }
}
