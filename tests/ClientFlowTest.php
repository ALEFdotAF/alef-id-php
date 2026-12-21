<?php

declare(strict_types=1);

namespace Alef\AlefId\Tests;

use Alef\AlefId\AuthorizationTransaction;
use Alef\AlefId\Exception\ConfigurationException;
use Alef\AlefId\Exception\OAuthServerException;
use Alef\AlefId\Exception\StateMismatchException;
use Alef\AlefId\InMemoryStateStore;
use Alef\AlefId\Tests\Support\JwtKeys;
use Alef\AlefId\Tests\Support\SdkFactory;
use Alef\AlefId\Tests\Support\TestHttpClient;
use Nyholm\Psr7\Response;
use PHPUnit\Framework\TestCase;

final class ClientFlowTest extends TestCase
{
    use SdkFactory;

    private function idToken(?string $nonce = null): string
    {
        return JwtKeys::encode([
            'iss' => 'https://id.example.test',
            'sub' => 'user-123',
            'aud' => 'client-123',
            'exp' => time() + 300,
            'iat' => time(),
            ...($nonce === null ? [] : ['nonce' => $nonce]),
        ]);
    }

    public function testDiscoveryReturnsValidatedMetadata(): void
    {
        $http = new TestHttpClient();
        $http->queueJson([
            'issuer' => 'https://id.example.test',
            'authorization_endpoint' => 'https://id.example.test/authorize',
            'token_endpoint' => 'https://id.example.test/token',
            'jwks_uri' => 'https://id.example.test/jwks',
            'code_challenge_methods_supported' => ['S256'],
        ]);

        $metadata = $this->client($http)->discover();

        self::assertSame('https://id.example.test/token', $metadata->tokenEndpoint);
        self::assertSame('GET', $http->assertOnlyRequest()->getMethod());
    }

    public function testDiscoveryRejectsIssuerMismatch(): void
    {
        $http = new TestHttpClient();
        $http->queueJson([
            'issuer' => 'https://attacker.test',
            'authorization_endpoint' => 'https://id.example.test/authorize',
            'token_endpoint' => 'https://id.example.test/token',
            'jwks_uri' => 'https://id.example.test/jwks',
        ]);

        $this->expectException(\Alef\AlefId\Exception\DiscoveryException::class);
        $this->client($http)->discover();
    }

    public function testCallbackExchangesCodeAndValidatesIdToken(): void
    {
        $store = new InMemoryStateStore();
        $verifier = str_repeat('a', 43);
        $store->save(new AuthorizationTransaction(
            'state-value',
            'nonce-value',
            $verifier,
            'https://app.example.test/oauth/callback',
            time() + 300,
        ));
        $http = new TestHttpClient();
        $http->queueJson([
            'access_token' => 'access-token-value',
            'token_type' => 'Bearer',
            'expires_in' => 3600,
            'refresh_token' => 'refresh-token-value',
            'id_token' => $this->idToken('nonce-value'),
        ]);
        $http->queueJson(['keys' => [JwtKeys::jwk()]]);

        $tokens = $this->client($http, $store)->handleCallback([
            'code' => 'code-value',
            'state' => 'state-value',
        ], $this->metadata());

        self::assertSame('access-token-value', $tokens->accessToken());
        self::assertSame('user-123', $tokens->claims()['sub']);
        self::assertCount(2, $http->requests);
        $request = $http->requests[0];
        $body = TestHttpClient::formBody($request);
        self::assertSame('authorization_code', $body['grant_type']);
        self::assertSame('code-value', $body['code']);
        self::assertSame($verifier, $body['code_verifier']);
        self::assertSame('https://app.example.test/oauth/callback', $body['redirect_uri']);
        self::assertSame('client-123', $body['client_id']);
        self::assertArrayNotHasKey('client_secret', $body);
        self::assertNull($store->consume('state-value'));
    }

    public function testCallbackRejectsUnknownStateBeforeHttp(): void
    {
        $http = new TestHttpClient();

        $this->expectException(StateMismatchException::class);
        $this->client($http)->handleCallback(['code' => 'code', 'state' => 'unknown'], $this->metadata());
        self::assertCount(0, $http->requests);
    }

    public function testRefreshKeepsExistingRefreshTokenWhenRotatedTokenIsOmitted(): void
    {
        $http = new TestHttpClient();
        $http->queueJson([
            'access_token' => 'new-access-token',
            'token_type' => 'Bearer',
            'id_token' => $this->idToken(),
        ]);
        $http->queueJson(['keys' => [JwtKeys::jwk()]]);

        $tokens = $this->client($http)->refresh('original-refresh-token', metadata: $this->metadata());

        self::assertSame('original-refresh-token', $tokens->refreshToken());
        self::assertSame('refresh_token', TestHttpClient::formBody($http->requests[0])['grant_type']);
    }

    public function testUserInfoUsesBearerHeaderAndValidatesSubject(): void
    {
        $http = new TestHttpClient();
        $http->queueJson(['sub' => 'user-123', 'name' => 'ALEF User']);

        $userInfo = $this->client($http)->userInfo('secret-access-token', 'user-123', $this->metadata());

        self::assertSame('ALEF User', $userInfo->claims()['name']);
        self::assertSame('Bearer secret-access-token', $http->requests[0]->getHeaderLine('Authorization'));
        self::assertStringNotContainsString('secret-access-token', (string) $http->requests[0]->getUri());
    }

    public function testRevokeSendsTokenInBody(): void
    {
        $http = new TestHttpClient();
        $http->queueResponse(new Response(200));

        $this->client($http)->revoke('sensitive-token', 'access_token', $this->metadata());

        $request = $http->assertOnlyRequest();
        self::assertSame('sensitive-token', TestHttpClient::formBody($request)['token']);
        self::assertStringNotContainsString('sensitive-token', (string) $request->getUri());
    }

    public function testPublicClientCannotIntrospect(): void
    {
        $this->expectException(ConfigurationException::class);
        $this->client(new TestHttpClient())->introspect('token', metadata: $this->metadata());
    }

    public function testConfidentialClientCanIntrospectWithBasicAuthentication(): void
    {
        $http = new TestHttpClient();
        $http->queueJson(['active' => true, 'sub' => 'user-123', 'client_id' => 'client-123']);

        $result = $this->client($http, config: $this->config('secret-value'))->introspect('token', metadata: $this->metadata());

        self::assertTrue($result->active);
        self::assertSame('Basic '.base64_encode('client-123:secret-value'), $http->requests[0]->getHeaderLine('Authorization'));
        self::assertArrayNotHasKey('client_secret', TestHttpClient::formBody($http->requests[0]));
    }

    public function testLogoutNeverPutsIdTokenInUrl(): void
    {
        $url = $this->client(new TestHttpClient())->createLogoutUrl(
            'https://app.example.test/signed-out',
            'logout-state-value',
            $this->metadata(),
        );

        self::assertStringNotContainsString('id_token', $url);
        self::assertStringNotContainsString('access_token', $url);
        parse_str(parse_url($url, PHP_URL_QUERY), $query);
        self::assertSame('logout-state-value', $query['state']);
    }

    public function testOAuthErrorsDoNotLeakSensitiveResponseBody(): void
    {
        $http = new TestHttpClient();
        $http->queueJson([
            'error' => 'invalid_grant',
            'error_description' => 'do-not-leak-sensitive-token-value',
        ], 400);

        try {
            $this->client($http)->refresh('sensitive-refresh-token', metadata: $this->metadata());
            self::fail('Expected an OAuth exception.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_grant', $exception->oauthError());
            self::assertStringNotContainsString('do-not-leak', (string) $exception);
            self::assertStringNotContainsString('sensitive-refresh-token', (string) $exception);
        }
    }

    public function testTokenDebugOutputIsRedacted(): void
    {
        $store = new InMemoryStateStore();
        $store->save(new AuthorizationTransaction('state', 'nonce', str_repeat('a', 43), 'https://app.example.test/oauth/callback', time() + 60));
        $http = new TestHttpClient();
        $http->queueJson([
            'access_token' => 'very-sensitive-access-token',
            'refresh_token' => 'very-sensitive-refresh-token',
            'id_token' => $this->idToken('nonce'),
            'token_type' => 'Bearer',
        ]);
        $http->queueJson(['keys' => [JwtKeys::jwk()]]);

        $tokens = $this->client($http, $store)->handleCallback(['code' => 'code', 'state' => 'state'], $this->metadata());
        $debug = print_r($tokens, true);

        self::assertStringNotContainsString('very-sensitive-access-token', $debug);
        self::assertStringNotContainsString('very-sensitive-refresh-token', $debug);
        self::assertStringContainsString('[redacted]', $debug);
    }
}
