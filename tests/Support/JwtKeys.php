<?php

declare(strict_types=1);

namespace Alef\AlefId\Tests\Support;

use Firebase\JWT\JWT;
use RuntimeException;

final class JwtKeys
{
    private static ?string $privateKey = null;

    /** @var array<string, mixed>|null */
    private static ?array $jwk = null;

    public static function encode(array $claims, string $keyId = 'test-key', ?string $algorithm = 'RS256', ?array $header = null): string
    {
        self::initialize();

        return JWT::encode($claims, self::$privateKey, $algorithm ?? 'RS256', $keyId, $header);
    }

    /** @return array<string, mixed> */
    public static function jwk(): array
    {
        self::initialize();

        return self::$jwk;
    }

    public static function base64Url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    private static function initialize(): void
    {
        if (self::$privateKey !== null) {
            return;
        }

        $openSslConfig = ['config' => __DIR__ . '/openssl.cnf'];
        $resource = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            ...$openSslConfig,
        ]);

        if ($resource === false || !openssl_pkey_export($resource, $privateKey, null, $openSslConfig)) {
            throw new RuntimeException('Unable to generate a test RSA key.');
        }

        $details = openssl_pkey_get_details($resource);

        if ($details === false) {
            throw new RuntimeException('Unable to read the test RSA key.');
        }

        self::$privateKey = $privateKey;
        self::$jwk = [
            'kty' => 'RSA',
            'use' => 'sig',
            'alg' => 'RS256',
            'kid' => 'test-key',
            'n' => self::base64Url($details['rsa']['n']),
            'e' => self::base64Url($details['rsa']['e']),
        ];
    }
}
