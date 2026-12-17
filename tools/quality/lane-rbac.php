<?php

declare(strict_types=1);

/*
 * The workload of the lane authorization-rbac, for kcode perf:cachegrind
 * (Specification 4.8.1 §13.4, E-078): an application checks a permission for
 * the requests it serves, and most actions have no policy, so the fallback to
 * RBAC is on the request path. Devkit passes the number of passes in $argv[1]
 * and counts the instructions of one steady pass. A pass asks 1,000 times
 * whether a user may read or delete an invoice, with no policy registered and
 * an in-memory permission loader; it reads every decision (E-094), and a run
 * whose count differs from the expected one fails (ADR-011).
 */

use KaririCode\Authorization\Contract\PermissionLoader;
use KaririCode\Authorization\Core\FallbackLayers;
use KaririCode\Authorization\Core\LayeredAuthorizer;
use KaririCode\Authorization\Core\PolicyRegistry;
use KaririCode\Authorization\ValueObject\Permission;
use KaririCode\Contract\Security\Identity;

require dirname(__DIR__, 2) . '/vendor/autoload.php';
require __DIR__ . '/lane-support.php';

// The cycle collector runs when its root buffer fills, at sizes unrelated to the
// authorizer, and would move a count from one run to the next (§13.4).
gc_disable();

const LANE_CHECKS = 1_000;

final readonly class LanePermissions implements PermissionLoader
{
    public function loadForIdentity(Identity $identity): array
    {
        return [Permission::of('invoice.read')];
    }

    public function hasPermission(Identity $identity, string $permissionName): bool
    {
        return $permissionName === 'invoice.read';
    }
}

$passes = (int) ($argv[1] ?? 1);

$audit = new LaneAudit();
$authorizer = new LayeredAuthorizer(
    policies: new PolicyRegistry(),
    audit: $audit,
    fallback: new FallbackLayers(permissions: new LanePermissions()),
);
$checks = [];
for ($index = 0; $index < LANE_CHECKS; ++$index) {
    $checks[] = [new LaneIdentity(sprintf('user-%03d', $index % 100)), $index % 2 === 0 ? 'invoice.read' : 'invoice.delete', 'invoice#' . $index];
}

$granted = 0;
for ($pass = 0; $pass < $passes; ++$pass) {
    foreach ($checks as [$identity, $action, $resource]) {
        if ($authorizer->can($identity, $action, $resource)) {
            ++$granted;
        }
    }
}

if ($granted !== $passes * LANE_CHECKS / 2 || $audit->decisions !== $passes * LANE_CHECKS) {
    fwrite(STDERR, sprintf("The lane granted %d and audited %d of %d checks.\n", $granted, $audit->decisions, $passes * LANE_CHECKS));
    exit(1);
}
