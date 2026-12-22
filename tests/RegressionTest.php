<?php

declare(strict_types=1);

namespace Alef\AlefId\Tests;

use Alef\AlefId\AuthorizationTransaction;
use Alef\AlefId\ClientConfig;
use Alef\AlefId\ClockInterface;
use Alef\AlefId\Exception\DiscoveryException;
use Alef\AlefId\Exception\ProtocolException;
use Alef\AlefId\Exception\TokenValidationException;
use Alef\AlefId\InMemoryStateStore;
use Alef\AlefId\ProviderMetadata;
use Alef\AlefId\Tests\Support\JwtKeys;
use Alef\AlefId\Tests\Support\SdkFactory;
use Alef\AlefId\Tests\Support\TestHttpClient;
use Alef\AlefId\UriValidator;
use PHPUnit\Framework\TestCase;

final class RegressionTest extends TestCase
{
    use SdkFactory;

    public function testIpv6LoopbackHttpIsAllowedWhenOptedIn(): void
    {
        UriValidator::validate('http://[::1]/callback', true);
        UriValidator::validate('http://[::1]:8080/callback', true);

        $this->expectNotToPerformAssertions();
    }

    public function testIssuerTrailingSlashIsNormalized(): void
    {
        $config = new ClientConfig(
            'https://id.example.test/',
            'client-123',
            ['https://app.example.test/oauth/callback'],
        );

        self::assertSame('https://id.example.test', $config->issuer);
        self::assertSame('https://id.example.test/.well-known/openid-configuration', $config->discoveryUrl());

        $metadata = ProviderMetadata::fromArray([
            'issuer' => 'https://id.example.test',
            'authorization_endpoint' => 'https://id.example.test/authorize',
            'token_endpoint' => 'https://id.example.test/token',
            'jwks_uri' => 'https://id.example.test/jwks',
        ], $config);

        self::assertSame('https://id.example.test', $metadata->issuer);
    }

    public function testInjectedMetadataCannotChangeIssuerOrUseHttpJwks(): void
    {
        $http = new TestHttpClient();
        $evil = new ProviderMetadata(
            'https://attacker.test',
            'https://attacker.test/authorize',
            'https://attacker.test/token',
            'http://169.254.169.254/latest/meta-data',
        );
        $jwt = JwtKeys::encode([
            'iss' => 'https://attacker.test',
            'sub' => 'user-123',
            'aud' => 'client-123',
            'exp' => time() + 300,
            'iat' => time(),
            'nonce' => 'n',
        ]);

        try {
            $this->client($http)->validateIdToken($jwt, 'n', $evil);
            self::fail('Expected injected metadata to be rejected.');
        } catch (DiscoveryException) {
            self::assertCount(0, $http->requests);
        }
    }

    public function testCallbackIssuerMustMatchWhenPresent(): void
    {
        $store = new InMemoryStateStore();
        $store->save(new AuthorizationTransaction(
            'state-value',
            'nonce-value',
            str_repeat('a', 43),
            'https://app.example.test/oauth/callback',
            time() + 300,
        ));

        $this->expectException(ProtocolException::class);
        $this->client(new TestHttpClient(), $store)->handleCallback([
            'code' => 'code-value',
            'state' => 'state-value',
            'iss' => 'https://attacker.test',
        ], $this->metadata());
    }

    public function testMatchingCallbackIssuerIsAccepted(): void
    {
        $store = new InMemoryStateStore();
        $store->save(new AuthorizationTransaction(
            'state-value',
            'nonce-value',
            str_repeat('a', 43),
            'https://app.example.test/oauth/callback',
            time() + 300,
        ));
        $http = new TestHttpClient();
        $http->queueJson([
            'access_token' => 'access-token-value',
            'token_type' => 'Bearer',
            'id_token' => JwtKeys::encode([
                'iss' => 'https://id.example.test',
                'sub' => 'user-123',
                'aud' => 'client-123',
                'exp' => time() + 300,
                'iat' => time(),
                'nonce' => 'nonce-value',
            ]),
        ]);
        $http->queueJson(['keys' => [JwtKeys::jwk()]]);

        $tokens = $this->client($http, $store)->handleCallback([
            'code' => 'code-value',
            'state' => 'state-value',
            'iss' => 'https://id.example.test',
        ], $this->metadata());

        self::assertSame('user-123', $tokens->claims()['sub']);
    }

    public function testUserInfoRequiresExpectedSubject(): void
    {
        $this->expectException(ProtocolException::class);
        $this->client(new TestHttpClient())->userInfo('access-token', null, $this->metadata());
    }

    public function testIdTokenCriticalHeaderIsRejected(): void
    {
        $http = new TestHttpClient();
        $jwt = JwtKeys::encode([
            'iss' => 'https://id.example.test',
            'sub' => 'user-123',
            'aud' => 'client-123',
            'exp' => time() + 300,
            'iat' => time(),
            'nonce' => 'nonce',
        ], header: ['crit' => ['b64'], 'b64' => true]);

        try {
            $this->client($http)->validateIdToken($jwt, 'nonce', $this->metadata());
            self::fail('Expected a critical-header ID token to be rejected.');
        } catch (TokenValidationException) {
            self::assertCount(0, $http->requests);
        }
    }

    public function testEncryptionJwkCannotValidateIdToken(): void
    {
        $jwk = JwtKeys::jwk();
        $jwk['use'] = 'enc';
        $http = new TestHttpClient();
        $http->queueJson(['keys' => [$jwk]]);
        $jwt = JwtKeys::encode([
            'iss' => 'https://id.example.test',
            'sub' => 'user-123',
            'aud' => 'client-123',
            'exp' => time() + 300,
            'iat' => time(),
            'nonce' => 'nonce',
        ]);

        $this->expectException(TokenValidationException::class);
        $this->client($http)->validateIdToken($jwt, 'nonce', $this->metadata());
    }

    public function testIdTokenValidationUsesInjectedClock(): void
    {
        $clock = new class implements ClockInterface {
            public function now(): int
            {
                return 1_700_000_000;
            }
        };
        $http = new TestHttpClient();
        $http->queueJson(['keys' => [JwtKeys::jwk()]]);
        $jwt = JwtKeys::encode([
            'iss' => 'https://id.example.test',
            'sub' => 'user-123',
            'aud' => 'client-123',
            'exp' => 1_700_000_300,
            'iat' => 1_700_000_000,
            'nonce' => 'nonce',
        ]);

        $claims = $this->client($http, clock: $clock)->validateIdToken($jwt, 'nonce', $this->metadata());

        self::assertSame('user-123', $claims['sub']);
    }
}
