<?php

declare(strict_types=1);

namespace Alef\AlefId\Tests;

use Alef\AlefId\AuthorizationTransaction;
use Alef\AlefId\Exception\ConfigurationException;
use Alef\AlefId\Exception\ProtocolException;
use Alef\AlefId\Exception\StateMismatchException;
use Alef\AlefId\Pkce;
use Alef\AlefId\Tests\Support\SdkFactory;
use Alef\AlefId\Tests\Support\TestHttpClient;
use PHPUnit\Framework\TestCase;

final class AuthorizationTest extends TestCase
{
    use SdkFactory;

    public function testAuthorizationUrlUsesStateNonceAndS256(): void
    {
        $store = new \Alef\AlefId\InMemoryStateStore();
        $client = $this->client(new TestHttpClient(), $store);

        $request = $client->createAuthorizationRequest(metadata: $this->metadata());
        parse_str(parse_url($request->authorizationUrl, PHP_URL_QUERY), $query);

        self::assertSame('code', $query['response_type']);
        self::assertSame('client-123', $query['client_id']);
        self::assertSame('https://app.example.test/oauth/callback', $query['redirect_uri']);
        self::assertSame('openid profile email', $query['scope']);
        self::assertSame('S256', $query['code_challenge_method']);
        self::assertSame($query['state'], $request->state);
        self::assertSame(Pkce::challenge($store->peek($request->state)->codeVerifier), $query['code_challenge']);
        self::assertNotSame($query['code_challenge'], $store->peek($request->state)->codeVerifier);
        self::assertSame(43, strlen($store->peek($request->state)->codeVerifier));
    }

    public function testCallerCannotOverrideSecurityParameters(): void
    {
        $client = $this->client(new TestHttpClient());

        $this->expectException(ProtocolException::class);
        $client->createAuthorizationRequest(parameters: ['response_type' => 'token'], metadata: $this->metadata());
    }

    public function testRedirectMustBeConfiguredExactly(): void
    {
        $client = $this->client(new TestHttpClient());

        $this->expectException(ConfigurationException::class);
        $client->createAuthorizationRequest('https://app.example.test@attacker.test/callback', metadata: $this->metadata());
    }

    public function testPkceMatchesRfc7636Example(): void
    {
        self::assertSame(
            'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
            Pkce::challenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'),
        );
    }

    public function testStateCanOnlyBeConsumedOnce(): void
    {
        $store = new \Alef\AlefId\InMemoryStateStore();
        $transaction = new AuthorizationTransaction('state-value', 'nonce', str_repeat('a', 43), 'https://app.example.test/callback', time() + 60);
        $store->save($transaction);

        self::assertSame($transaction, $store->consume('state-value'));
        self::assertNull($store->consume('state-value'));
    }

    public function testExpiredStateIsRejected(): void
    {
        $store = new \Alef\AlefId\InMemoryStateStore();
        $store->save(new AuthorizationTransaction('state-value', 'nonce', str_repeat('a', 43), 'https://app.example.test/callback', time() - 1));

        $this->expectException(StateMismatchException::class);
        $this->client(new TestHttpClient(), $store)->handleCallback([
            'state' => 'state-value',
            'code' => 'code-value',
        ], $this->metadata());
    }
}
