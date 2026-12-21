<?php

declare(strict_types=1);

namespace Alef\AlefId\Tests;

use Alef\AlefId\ClientConfig;
use Alef\AlefId\Exception\ConfigurationException;
use Alef\AlefId\Tests\Support\SdkFactory;
use PHPUnit\Framework\TestCase;

final class ClientConfigTest extends TestCase
{
    use SdkFactory;

    public function testPublicClientConfiguration(): void
    {
        $config = $this->config();

        self::assertTrue($config->isPublic());
        self::assertSame('https://id.example.test/.well-known/openid-configuration', $config->discoveryUrl());
    }

    public function testPublicClientRejectsClientSecret(): void
    {
        $this->expectException(ConfigurationException::class);

        ClientConfig::publicClient(
            'https://id.example.test',
            'client-123',
            ['https://app.example.test/callback'],
            'must-not-be-used',
        );
    }

    public function testConfidentialClientRequiresSecret(): void
    {
        $this->expectException(ConfigurationException::class);

        ClientConfig::confidentialClient(
            'https://id.example.test',
            'client-123',
            ['https://app.example.test/callback'],
            '',
        );
    }

    public function testRejectsInsecureIssuerByDefault(): void
    {
        $this->expectException(ConfigurationException::class);

        new ClientConfig('http://id.example.test', 'client', ['https://app.example.test/callback']);
    }

    public function testExactRedirectMatchingRejectsLookalike(): void
    {
        $this->expectException(ConfigurationException::class);

        $this->config()->assertRedirectUri('https://app.example.test/oauth/callback/');
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('unsupportedAlgorithms')]
    public function testUnsupportedJwtAlgorithmsAreRejected(string $algorithm): void
    {
        $this->expectException(ConfigurationException::class);

        new ClientConfig(
            'https://id.example.test',
            'client',
            ['https://app.example.test/callback'],
            allowedAlgorithms: [$algorithm],
        );
    }

    public static function unsupportedAlgorithms(): iterable
    {
        yield 'symmetric' => ['HS256'];
        yield 'disabled' => ['none'];
        yield 'unsupported ES512' => ['ES512'];
        yield 'unsupported PS384' => ['PS384'];
        yield 'unsupported PS512' => ['PS512'];
    }
}
