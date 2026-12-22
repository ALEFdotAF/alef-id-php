<?php

declare(strict_types=1);

namespace Alef\AlefId\Tests\Support;

use Alef\AlefId\AlefIdClient;
use Alef\AlefId\ClientConfig;
use Alef\AlefId\InMemoryStateStore;
use Alef\AlefId\ProviderMetadata;
use Nyholm\Psr7\Factory\Psr17Factory;

trait SdkFactory
{
    private function config(?string $secret = null): ClientConfig
    {
        return new ClientConfig(
            issuer: 'https://id.example.test',
            clientId: 'client-123',
            redirectUris: ['https://app.example.test/oauth/callback'],
            clientSecret: $secret,
            postLogoutRedirectUris: ['https://app.example.test/signed-out'],
        );
    }

    private function client(
        TestHttpClient $http,
        ?InMemoryStateStore $store = null,
        ?ClientConfig $config = null,
        ?\Alef\AlefId\ClockInterface $clock = null,
    ): AlefIdClient {
        $factory = new Psr17Factory();

        return new AlefIdClient(
            $config ?? $this->config(),
            $store ?? new InMemoryStateStore(),
            $http,
            $factory,
            $factory,
            $clock,
        );
    }

    private function metadata(): ProviderMetadata
    {
        return ProviderMetadata::fromArray([
            'issuer' => 'https://id.example.test',
            'authorization_endpoint' => 'https://id.example.test/authorize',
            'token_endpoint' => 'https://id.example.test/token',
            'jwks_uri' => 'https://id.example.test/jwks.json',
            'userinfo_endpoint' => 'https://id.example.test/userinfo',
            'revocation_endpoint' => 'https://id.example.test/revoke',
            'introspection_endpoint' => 'https://id.example.test/introspect',
            'end_session_endpoint' => 'https://id.example.test/logout',
            'code_challenge_methods_supported' => ['S256'],
        ], $this->config());
    }
}
