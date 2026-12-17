<?php

declare(strict_types=1);

/*
 * The workload of the lane authorization-policy, for kcode perf:cachegrind
 * (Specification 4.8.1 §13.4, E-078): an application checks a permission for
 * the requests it serves, so LayeredAuthorizer::can() is on the request path.
 * Devkit passes the number of passes in $argv[1] and counts the instructions
 * of one steady pass. A pass asks 1,000 times whether a user may update a
 * post through a type policy, half of them for a post of their own; it reads
 * every decision (E-094), and a run whose count differs from the expected one
 * fails (ADR-011).
 */

use KaririCode\Authorization\Core\LayeredAuthorizer;
use KaririCode\Authorization\Core\PolicyRegistry;

require dirname(__DIR__, 2) . '/vendor/autoload.php';
require __DIR__ . '/lane-support.php';

// The cycle collector runs when its root buffer fills, at sizes unrelated to the
// authorizer, and would move a count from one run to the next (§13.4).
gc_disable();

const LANE_CHECKS = 1_000;

$passes = (int) ($argv[1] ?? 1);

$audit = new LaneAudit();
$authorizer = new LayeredAuthorizer(
    policies: new PolicyRegistry()->withTypePolicy('post', new LanePostPolicy()),
    audit: $audit,
);
$checks = [];
for ($index = 0; $index < LANE_CHECKS; ++$index) {
    $user = sprintf('user-%03d', $index % 100);
    $author = $index % 2 === 0 ? $user : 'someone-else';
    $checks[] = [new LaneIdentity($user), 'post#' . $index, ['authorId' => $author]];
}

$granted = 0;
for ($pass = 0; $pass < $passes; ++$pass) {
    foreach ($checks as [$identity, $resource, $attributes]) {
        if ($authorizer->can($identity, 'post.update', $resource, $attributes)) {
            ++$granted;
        }
    }
}

if ($granted !== $passes * LANE_CHECKS / 2 || $audit->decisions !== $passes * LANE_CHECKS) {
    fwrite(STDERR, sprintf("The lane granted %d and audited %d of %d checks.\n", $granted, $audit->decisions, $passes * LANE_CHECKS));
    exit(1);
}
