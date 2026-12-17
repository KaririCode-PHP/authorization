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
 * The policy decision point of the component: evaluates a context through
 * the layered pipeline and returns an audited verdict.
 *
 * Preconditions: never returns Abstain — the last stage turns an undecided
 * context into a closed-world denial. Exceptions from policies and loaders
 * propagate unchanged (fail closed); the host's error handler logs them
 * (OWASP ASVS 5.0 16.3.4). The bypass never applies to anonymous identities.
 *
 * Thread-safety: stateless after construction; share one instance across
 * requests and Swoole coroutines (ARFA 1.3 P1).
 *
 * Side effects: one audit call per decision, before the result is returned;
 * an audit failure raises AuditFailedException and withholds the decision.
 *
 * Example:
 *
 *     $authorizer = new LayeredAuthorizer(policies: $registry, audit: $audit, fallback: new FallbackLayers(permissions: $rbac));
 *     $authorizer->can($identity, 'post.delete', 'post#42');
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
