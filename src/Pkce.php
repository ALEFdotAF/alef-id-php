<?php

declare(strict_types=1);

namespace Alef\AlefId;

use Alef\AlefId\Exception\ProtocolException;

final class Pkce
{
    public static function verifier(): string
    {
        return self::base64Url(random_bytes(32));
    }

    public static function challenge(string $verifier): string
    {
        $length = strlen($verifier);

        if ($length < 43 || $length > 128 || preg_match('/^[A-Za-z0-9._~-]+$/D', $verifier) !== 1) {
            throw new ProtocolException('The PKCE verifier does not satisfy RFC 7636.');
        }

        return self::base64Url(hash('sha256', $verifier, true));
    }

    public static function base64Url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
