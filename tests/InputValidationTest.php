<?php

declare(strict_types=1);

namespace Alef\AlefId\Tests;

use Alef\AlefId\ClientConfig;
use Alef\AlefId\Exception\ConfigurationException;
use Alef\AlefId\Exception\ProtocolException;
use Alef\AlefId\Tests\Support\SdkFactory;
use Alef\AlefId\Tests\Support\TestHttpClient;
use Alef\AlefId\TokenSet;
use PHPUnit\Framework\TestCase;

final class InputValidationTest extends TestCase
{
    use SdkFactory;

    public function testClientSecretIsRedactedFromDebugOutput(): void
    {
        $config = $this->config('do-not-expose-this-test-secret');

        self::assertStringNotContainsString('do-not-expose-this-test-secret', print_r($config, true));
        self::assertStringContainsString('[redacted]', print_r($config, true));
    }

    public function testRedirectUrisAreValidatedBeforeDeduplication(): void
    {
        $this->expectException(ConfigurationException::class);

        new ClientConfig('https://id.example.test', 'client', [['not-a-string']]);
    }

    public function testRedirectUrisMustBeAList(): void
    {
        $this->expectException(ConfigurationException::class);

        new ClientConfig('https://id.example.test', 'client', ['first' => 'https://app.example.test/callback']);
    }

    public function testScopesAreValidatedBeforeDeduplication(): void
    {
        $client = $this->client(new TestHttpClient());

        $this->expectException(ProtocolException::class);
        $client->createAuthorizationRequest(scopes: [['not-a-string']], metadata: $this->metadata());
    }

    public function testAlgorithmsAreValidatedBeforeComparison(): void
    {
        $this->expectException(ConfigurationException::class);

        new ClientConfig(
            'https://id.example.test',
            'client',
            ['https://app.example.test/callback'],
            allowedAlgorithms: [['RS256']],
        );
    }

    public function testOnlyBearerTokenResponsesAreAccepted(): void
    {
        $this->expectException(ProtocolException::class);

        TokenSet::fromArray([
            'access_token' => 'access-token',
            'token_type' => 'MAC',
        ]);
    }
}
