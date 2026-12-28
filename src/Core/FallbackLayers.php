<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Core;

use KaririCode\Authorization\Contract\AclLoader;
use KaririCode\Authorization\Contract\PermissionLoader;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;

// ── Fallback Layers (pipeline stages 3–4) ────────────────────────────

/**
 * The layers consulted only when the policy stage abstains: role-based
 * permissions (stage 3) and per-resource ACL entries (stage 4).
 *
 * The type makes the fall-through rule structural: RBAC and ACL can only add
 * a grant to a context no policy decided; a policy denial never reaches it.
 *
 * Preconditions: both loaders are optional; an empty instance always
 * abstains. decide() returns Granted or Abstain, never Denied.
 *
 * Thread-safety: immutable; safe to share.
 *
 * Side effects: delegates to the loaders, which typically read a store.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Core\FallbackLayers;
 * use KaririCode\Authorization\Enum\Decision;
 * use KaririCode\Authorization\ValueObject\AuthorizationContext;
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
 * $context = new AuthorizationContext($identity, 'post.edit');
 *
 * // with no RBAC or ACL source, the layers have no opinion
 * assert((new FallbackLayers())->decide($context)->decision === Decision::Abstain);
 * ```
 *
 * References: ADR-001; OWASP ASVS 5.0 8.2.1, 8.2.2.
 *
 * @since 4.0.0
 *
 * @api
 */
final readonly class FallbackLayers
{
    public function __construct(
        private ?PermissionLoader $permissions = null,
        private ?AclLoader $acl = null,
    ) {}

    /**
     * Grant via RBAC or ACL, otherwise abstain. Never returns Denied: the
     * closed-world implicit deny belongs to the pipeline's final stage.
     */
    public function decide(AuthorizationContext $context): AuthorizationResult
    {
        $resourceType = $context->resource->type ?? '';

        if ($this->grantsByRole($context)) {
            return AuthorizationResult::granted(
                reason: \sprintf('RBAC: permission "%s" is granted.', $context->action),
                action: $context->action,
                resourceType: $resourceType,
            );
        }

        if ($this->grantsByAcl($context)) {
            return AuthorizationResult::granted(
                reason: \sprintf('ACL: explicit "%s" entry on the resource.', $context->action),
                action: $context->action,
                resourceType: $resourceType,
            );
        }

        return AuthorizationResult::abstain(
            action: $context->action,
            resourceType: $resourceType,
            reason: 'No RBAC permission or ACL entry grants the action.',
        );
    }

    private function grantsByRole(AuthorizationContext $context): bool
    {
        return null !== $this->permissions
            && $this->permissions->hasPermission($context->identity, $context->action);
    }

    private function grantsByAcl(AuthorizationContext $context): bool
    {
        return null !== $this->acl
            && null !== $context->resource
            && $this->acl->hasAclPermission(
                identity: $context->identity,
                resource: $context->resource,
                permissionName: $context->action,
                at: $context->requestedAt,
            );
    }
}
