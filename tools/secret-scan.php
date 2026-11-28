<?php

declare(strict_types=1);

// Secret scan of the repository (Spec V4.3.3 §24). Fails when a tracked
// file contains a credential-shaped string. `--self-test` proves every
// pattern still fires, using samples assembled at run time so this file
// never matches itself. Usage: php tools/secret-scan.php [--self-test]

$patterns = [
    'private key'         => '/-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/',
    'AWS access key id'   => '/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/',
    'GitHub token'        => '/\bgh[pousr]_[A-Za-z0-9]{36,}\b/',
    'Slack token'         => '/\bxox[abprs]-[A-Za-z0-9-]{10,}\b/',
    'Stripe live key'     => '/\b[rs]k_live_[A-Za-z0-9]{20,}\b/',
    'credential in a URL' => '#[a-z][a-z0-9+.-]*://[^/\s:@\'"]+:[^/\s:@\'"]{6,}@#i',
    'assigned secret'     => '/(?i:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*[\'"][^\'"\s]{16,}[\'"]/',
];

if (in_array('--self-test', $argv, true)) {
    $samples = [
        'private key'         => '-----BEGIN ' . 'RSA PRIVATE KEY-----',
        'AWS access key id'   => 'AKIA' . str_repeat('Z', 16),
        'GitHub token'        => 'ghp' . '_' . str_repeat('a', 36),
        'Slack token'         => 'xox' . 'b-' . str_repeat('1', 12),
        'Stripe live key'     => 'sk' . '_live_' . str_repeat('x', 24),
        'credential in a URL' => 'https://admin' . ':hunter2hunter2' . '@db.example.test',
        'assigned secret'     => 'api_key' . " = '" . str_repeat('k', 20) . "'",
    ];
    foreach ($patterns as $name => $pattern) {
        if (1 !== preg_match($pattern, $samples[$name])) {
            fwrite(STDERR, "self-test: pattern '{$name}' did not fire\n");
            exit(1);
        }
    }
    fwrite(STDOUT, sprintf("secret-scan self-test: %d patterns fire\n", count($patterns)));
    exit(0);
}

$root     = dirname(__DIR__);
$skip     = '#/(?:vendor|\.git|build|\.phpunit\.cache)/#';
$findings = [];
$scanned  = 0;
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)) as $file) {
    if (!$file instanceof SplFileInfo || !$file->isFile() || 1 === preg_match($skip, $file->getPathname())) {
        continue;
    }
    $contents = file_get_contents($file->getPathname());
    if (false === $contents || str_contains($contents, "\0")) {
        continue;
    }
    ++$scanned;
    foreach ($patterns as $name => $pattern) {
        if (1 === preg_match($pattern, $contents)) {
            $findings[] = sprintf('%s: %s', substr($file->getPathname(), strlen($root) + 1), $name);
        }
    }
}

foreach ($findings as $finding) {
    fwrite(STDERR, "SECRET {$finding}\n");
}
fwrite(STDOUT, sprintf("secret-scan: %d files scanned, %d finding(s)\n", $scanned, count($findings)));
exit([] === $findings ? 0 : 1);
