<?php

declare(strict_types=1);

// CycloneDX 1.5 SBOM from composer.lock (Spec V4.3.3 §24, §32).
// Usage: php tools/sbom.php [output.json]; COMPOSER_ROOT_VERSION names the
// version of this package (CI sets it from the tag).

$root = getcwd() ?: dirname(__DIR__); // composer scripts run from the package root
if (!is_file($root . '/composer.lock')) {
    fwrite(STDERR, "sbom: composer.lock not found; run composer install first\n");
    exit(1);
}

/** @return array<mixed> */
$readJson = static function (string $path): array {
    $decoded = json_decode((string) file_get_contents($path), true, flags: JSON_THROW_ON_ERROR);

    return is_array($decoded) ? $decoded : [];
};
$text = static fn(mixed $value): string => is_string($value) ? $value : '';

/** @return list<array<mixed>> */
$packages = static function (array $lock, string $key): array {
    $list = $lock[$key] ?? [];

    return is_array($list) ? array_values(array_filter($list, is_array(...))) : [];
};

/** @return array<string, mixed> */
$component = static function (array $package, string $scope) use ($text): array {
    $name     = $text($package['name'] ?? null);
    $version  = ltrim($text($package['version'] ?? null), 'v');
    $licenses = is_array($package['license'] ?? null) ? array_values(array_filter($package['license'], is_string(...))) : [];

    return [
        'type'     => 'library',
        'bom-ref'  => "pkg:composer/{$name}@{$version}",
        'name'     => $name,
        'version'  => $version,
        'scope'    => $scope,
        'purl'     => "pkg:composer/{$name}@{$version}",
        'licenses' => array_map(static fn(string $id): array => ['license' => ['id' => $id]], $licenses),
    ];
};

$lock = $readJson($root . '/composer.lock');
$self = $readJson($root . '/composer.json');

$hex     = bin2hex(random_bytes(16));
$hex[12] = '4';
$hex[16] = dechex(8 | (hexdec($hex[16]) & 3));
$uuid    = sprintf('%s-%s-%s-%s-%s', substr($hex, 0, 8), substr($hex, 8, 4), substr($hex, 12, 4), substr($hex, 16, 4), substr($hex, 20, 12));
$name    = '' !== $text($self['name'] ?? null) ? $text($self['name']) : 'unknown';
$ver     = getenv('COMPOSER_ROOT_VERSION') ?: 'dev-main';

$bom = [
    'bomFormat'    => 'CycloneDX',
    'specVersion'  => '1.5',
    'serialNumber' => "urn:uuid:{$uuid}",
    'version'      => 1,
    'metadata'     => [
        'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
        'tools'     => [['name' => 'tools/sbom.php']],
        'component' => ['type' => 'library', 'bom-ref' => "pkg:composer/{$name}@{$ver}", 'name' => $name, 'version' => $ver, 'purl' => "pkg:composer/{$name}@{$ver}"],
    ],
    'components' => [
        ...array_map(static fn(array $p): array => $component($p, 'required'), $packages($lock, 'packages')),
        ...array_map(static fn(array $p): array => $component($p, 'excluded'), $packages($lock, 'packages-dev')),
    ],
];

$output = $argv[1] ?? 'sbom.cdx.json';
file_put_contents($output, json_encode($bom, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n");
fwrite(STDOUT, sprintf("sbom: %d components written to %s\n", count($bom['components']), $output));
