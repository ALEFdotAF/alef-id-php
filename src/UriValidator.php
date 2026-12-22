<?php

declare(strict_types=1);

namespace Alef\AlefId;

use Alef\AlefId\Exception\ConfigurationException;

final class UriValidator
{
    public static function validate(string $uri, bool $allowInsecureHttp, bool $allowQuery = true): void
    {
        if ($uri === '' || strlen($uri) > 2048 || preg_match('/[\x00-\x20\x7f]/', $uri) === 1) {
            throw new ConfigurationException('A URI is empty, too long, or contains invalid characters.');
        }

        $parts = parse_url($uri);

        if ($parts === false || !isset($parts['scheme'], $parts['host']) || isset($parts['user'], $parts['pass'], $parts['fragment'])) {
            throw new ConfigurationException('URIs must be absolute and must not contain credentials or fragments.');
        }

        if (!$allowQuery && isset($parts['query'])) {
            throw new ConfigurationException('This URI must not contain a query string.');
        }

        $scheme = strtolower($parts['scheme']);

        if ($scheme === 'https') {
            return;
        }

        $host = strtolower(rtrim((string) $parts['host'], '.'));
        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            $host = substr($host, 1, -1);
        }

        if ($allowInsecureHttp && $scheme === 'http' && in_array($host, ['localhost', '127.0.0.1', '::1'], true)) {
            return;
        }

        throw new ConfigurationException('HTTPS is required; loopback HTTP requires explicit opt-in.');
    }
}
