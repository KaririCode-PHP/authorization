<?php

declare(strict_types=1);

// Spec V4.3.3 §13 budgets on the AST — cyclomatic ≤ 10, cognitive ≤ 15,
// nesting ≤ 3, parameters ≤ 4 — and §30 named arguments at 3+ arguments.
// Usage: php tools/complexity.php [dir]

use KaririCode\Authorization\Tools\ComplexityAnalyzer;

require dirname(__DIR__) . '/vendor/autoload.php';

$root  = $argv[1] ?? dirname(__DIR__) . '/src';
$files = [];
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)) as $file) {
    if ($file instanceof SplFileInfo && 'php' === $file->getExtension()) {
        $files[] = $file->getPathname();
    }
}
sort($files);

$metrics    = new ComplexityAnalyzer()->analyze($files);
$violations = ComplexityAnalyzer::violations($metrics);
$peaks      = ComplexityAnalyzer::peaks($metrics);

printf(
    "%d methods in %d files — max cyclomatic %d (≤ %d), cognitive %d (≤ %d), nesting %d (≤ %d), parameters %d (≤ %d)\n",
    count($metrics),
    count($files),
    $peaks['cyclomatic'],
    ComplexityAnalyzer::MAX_CYCLOMATIC,
    $peaks['cognitive'],
    ComplexityAnalyzer::MAX_COGNITIVE,
    $peaks['nesting'],
    ComplexityAnalyzer::MAX_NESTING,
    $peaks['parameters'],
    ComplexityAnalyzer::MAX_PARAMETERS,
);

foreach ($violations as $violation) {
    fwrite(STDERR, 'VIOLATION ' . $violation . "\n");
}

exit([] === $violations ? 0 : 1);
