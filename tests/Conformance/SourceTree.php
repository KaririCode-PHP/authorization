<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Conformance;

/** Enumerates the component's source files, their declared types and their code without comments. */
final class SourceTree
{
    public const string NAMESPACE = 'KaririCode\\Authorization\\';

    public static function root(): string
    {
        return \dirname(__DIR__, 2);
    }

    /** @return array<string, string> relative path => absolute path */
    public static function files(string $dir = 'src'): array
    {
        $files    = [];
        $iterator = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(self::root() . '/' . $dir, \FilesystemIterator::SKIP_DOTS));
        foreach ($iterator as $file) {
            \assert($file instanceof \SplFileInfo);
            if ('php' === $file->getExtension()) {
                $files[\substr($file->getPathname(), \strlen(self::root()) + 1)] = $file->getPathname();
            }
        }
        \ksort($files);

        return $files;
    }

    /** @return array<string, \ReflectionClass<object>> FQCN => reflection */
    public static function types(): array
    {
        $types = [];
        foreach (\array_keys(self::files()) as $relative) {
            $fqcn = self::NAMESPACE . \str_replace('/', '\\', \substr($relative, 4, -4));
            if (\class_exists($fqcn) || \interface_exists($fqcn) || \enum_exists($fqcn)) {
                $types[$fqcn] = new \ReflectionClass($fqcn);
            }
        }

        return $types;
    }

    public static function read(string $absolutePath): string
    {
        $contents = \file_get_contents($absolutePath);
        \assert(\is_string($contents));

        return $contents;
    }

    /** The source with comments and docblocks removed, so examples in prose never count as code. */
    public static function code(string $absolutePath): string
    {
        return \implode('', \array_map(
            static fn(\PhpToken $token): string => $token->is([\T_COMMENT, \T_DOC_COMMENT]) ? '' : $token->text,
            \PhpToken::tokenize(self::read($absolutePath)),
        ));
    }
}
