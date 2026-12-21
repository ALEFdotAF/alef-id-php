<?php

declare(strict_types=1);

namespace Alef\AlefId\Tests;

use Alef\AlefId\AuthorizationTransaction;
use Alef\AlefId\Exception\ProtocolException;
use Alef\AlefId\Exception\TokenValidationException;
use Alef\AlefId\InMemoryStateStore;
use Alef\AlefId\Tests\Support\JwtKeys;
use Alef\AlefId\Tests\Support\SdkFactory;
use Alef\AlefId\Tests\Support\TestHttpClient;
use Nyholm\Psr7\Response;
use PHPUnit\Framework\TestCase;

final class SecurityTest extends TestCase
{
    use SdkFactory;

    public function testTokenEndpointResponseCannotBeOversized(): void
    {
        $store = new InMemoryStateStore();
        $store->save(new AuthorizationTransaction('state', 'nonce', str_repeat('a', 43), 'https://app.example.test/oauth/callback', time() + 60));
        $http = new TestHttpClient();
        $http->queueResponse(new Response(200, ['Content-Type' => 'application/json'], str_repeat('x', 1024 * 1024 + 1)));

        $this->expectException(ProtocolException::class);
        $this->client($http, $store)->handleCallback(['code' => 'code', 'state' => 'state'], $this->metadata());
    }

    public function testCallbackErrorDoesNotEchoDescription(): void
    {
        try {
            $this->client(new TestHttpClient())->handleCallback([
                'error' => 'access_denied',
                'error_description' => 'sensitive-description',
            ], $this->metadata());
            self::fail('Expected an OAuth exception.');
        } catch (\Alef\AlefId\Exception\OAuthServerException $exception) {
            self::assertSame('access_denied', $exception->oauthError());
            self::assertStringNotContainsString('sensitive-description', (string) $exception);
        }
    }

    public function testInvalidJsonIsRejectedWithoutLeakingBody(): void
    {
        $http = new TestHttpClient();
        $http->queueResponse(new Response(200, ['Content-Type' => 'application/json'], 'sensitive-not-json'));

        try {
            $this->client($http)->discover();
            self::fail('Expected a protocol exception.');
        } catch (ProtocolException $exception) {
            self::assertStringNotContainsString('sensitive-not-json', (string) $exception);
        }
    }

    public function testInvalidUserInfoSubjectIsRejected(): void
    {
        $http = new TestHttpClient();
        $http->queueJson(['sub' => 'attacker-user']);

        $this->expectException(TokenValidationException::class);
        $this->client($http)->userInfo('access-token', 'expected-user', $this->metadata());
    }

    public function testJwksWithDuplicateKeyIdsIsRejected(): void
    {
        $http = new TestHttpClient();
        $http->queueJson(['keys' => [JwtKeys::jwk(), JwtKeys::jwk()]]);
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
}
