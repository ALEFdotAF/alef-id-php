<?php

declare(strict_types=1);

namespace Alef\AlefId\Tests;

use Alef\AlefId\Exception\TokenValidationException;
use Alef\AlefId\Tests\Support\JwtKeys;
use Alef\AlefId\Tests\Support\SdkFactory;
use Alef\AlefId\Tests\Support\TestHttpClient;
use Firebase\JWT\JWT;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class IdTokenValidatorTest extends TestCase
{
    use SdkFactory;

    private function claims(array $overrides = []): array
    {
        return array_merge([
            'iss' => 'https://id.example.test',
            'sub' => 'user-123',
            'aud' => 'client-123',
            'exp' => time() + 300,
            'iat' => time(),
            'nonce' => 'expected-nonce',
        ], $overrides);
    }

    private function validate(array $claims, ?string $nonce = 'expected-nonce', ?string $jwt = null): array
    {
        $http = new TestHttpClient();
        $http->queueJson(['keys' => [JwtKeys::jwk()]]);

        return $this->client($http)->validateIdToken(
            $jwt ?? JwtKeys::encode($claims),
            $nonce,
            $this->metadata(),
        );
    }

    public function testValidIdToken(): void
    {
        $claims = $this->validate($this->claims());

        self::assertSame('user-123', $claims['sub']);
    }

    /** @param array<string, mixed> $claims */
    #[DataProvider('invalidClaims')]
    public function testRejectsInvalidClaims(array $claims): void
    {
        $this->expectException(TokenValidationException::class);
        $this->validate($claims);
    }

    public static function invalidClaims(): iterable
    {
        yield 'issuer' => [['iss' => 'https://attacker.test']];
        yield 'audience' => [['aud' => 'another-client']];
        yield 'expired' => [['exp' => time() - 3600]];
        yield 'future iat' => [['iat' => time() + 3600]];
        yield 'missing expiry' => [['exp' => null]];
        yield 'missing iat' => [['iat' => null]];
        yield 'missing subject' => [['sub' => '']];
        yield 'nonce' => [['nonce' => 'wrong-nonce']];
        yield 'multiple audiences without azp' => [['aud' => ['client-123', 'other-client']]];
        yield 'wrong azp' => [['aud' => ['client-123', 'other-client'], 'azp' => 'other-client']];
    }

    public function testAcceptsMultipleAudiencesWithMatchingAzp(): void
    {
        $claims = $this->validate($this->claims([
            'aud' => ['client-123', 'other-client'],
            'azp' => 'client-123',
        ]));

        self::assertSame('client-123', $claims['azp']);
    }

    public function testRejectsUnknownKid(): void
    {
        $this->expectException(TokenValidationException::class);
        $this->validate($this->claims(), jwt: JwtKeys::encode($this->claims(), 'unknown-key'));
    }

    public function testRejectsTamperedSignature(): void
    {
        $jwt = JwtKeys::encode($this->claims());
        $parts = explode('.', $jwt);
        $parts[2][0] = $parts[2][0] === 'A' ? 'B' : 'A';

        $this->expectException(TokenValidationException::class);
        $this->validate($this->claims(), jwt: implode('.', $parts));
    }

    public function testRejectsMissingKidBeforeSignatureValidation(): void
    {
        $jwt = JwtKeys::encode($this->claims());
        $parts = explode('.', $jwt);
        $header = json_decode(JWT::urlsafeB64Decode($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        unset($header['kid']);
        $parts[0] = JwtKeys::base64Url(json_encode($header, JSON_THROW_ON_ERROR));

        $this->expectException(TokenValidationException::class);
        $this->validate($this->claims(), jwt: implode('.', $parts));
    }

    public function testRejectsDisallowedAlgorithm(): void
    {
        $jwt = JwtKeys::encode($this->claims());
        $parts = explode('.', $jwt);
        $header = json_decode(JWT::urlsafeB64Decode($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $header['alg'] = 'HS256';
        $parts[0] = JwtKeys::base64Url(json_encode($header, JSON_THROW_ON_ERROR));

        $this->expectException(TokenValidationException::class);
        $this->validate($this->claims(), jwt: implode('.', $parts));
    }

    public function testNonceIsRequiredDuringAuthorizationCodeValidation(): void
    {
        $claims = $this->claims();
        unset($claims['nonce']);

        $this->expectException(TokenValidationException::class);
        $this->validate($claims);
    }
}
