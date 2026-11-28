<?php

declare(strict_types=1);

// Spec V4.3.3 §29.1 — code style: PER Coding Style (the spec pins 3.1;
// php-cs-fixer ships @PER-CS3x0) plus the ecosystem conventions.

$finder = PhpCsFixer\Finder::create()
    ->in([__DIR__ . '/src', __DIR__ . '/tests', __DIR__ . '/tools']);

return (new PhpCsFixer\Config())
    ->setRiskyAllowed(true)
    ->setRules([
        '@PER-CS3x0'                 => true,
        '@PER-CS3x0:risky'           => true,
        'declare_strict_types'       => true,
        'native_function_invocation' => ['include' => ['@all'], 'scope' => 'namespaced', 'strict' => true],
        'no_unused_imports'          => true,
        'ordered_imports'            => ['imports_order' => ['class', 'function', 'const'], 'sort_algorithm' => 'alpha'],
        'yoda_style'                 => ['equal' => true, 'identical' => true, 'less_and_greater' => null],
        'binary_operator_spaces'     => ['default' => 'single_space', 'operators' => ['=>' => 'align_single_space_minimal', '=' => 'align_single_space_minimal']],
        'single_quote'               => true,
        'trailing_comma_in_multiline' => ['elements' => ['arguments', 'arrays', 'match', 'parameters']],
    ])
    ->setFinder($finder);
