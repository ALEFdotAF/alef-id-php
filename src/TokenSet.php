<?php

declare(strict_types=1);

namespace Alef\AlefId;

use Alef\AlefId\Exception\ProtocolException;

final class TokenSet
{
    private function __construct(
        private readonly string $accessToken,
        private readonly string $tokenType,
        private readonly ?int $expiresAt,
        private readonly ?string $refreshToken,
        private readonly ?string $idToken,
        private readonly ?string $scope,
        private readonly array $claims,
    ) {
    }

    public static function fromArray(#[\SensitiveParameter] array $response, array $claims = [], ?int $now = null): self
    {
        $accessToken = self::requiredString($response, 'access_token');
        $tokenType = self::requiredString($response, 'token_type');

        if (strcasecmp($tokenType, 'Bearer') !== 0) {
            throw new ProtocolException('Only Bearer token responses are supported.');
        }
        $refreshToken = self::optionalString($response, 'refresh_token');
        $idToken = self::optionalString($response, 'id_token');
        $scope = self::optionalString($response, 'scope');
        $expiresIn = $response['expires_in'] ?? null;

        if ($expiresIn !== null && (!is_int($expiresIn) || $expiresIn <= 0)) {
            throw new ProtocolException('The token response contains an invalid expiry.');
        }

        return new self(
            $accessToken,
            $tokenType,
            $expiresIn === null ? null : ($now ?? time()) + $expiresIn,
            $refreshToken,
            $idToken,
            $scope,
            $claims,
        );
    }

    public function accessToken(): string
    {
        return $this->accessToken;
    }

    public function tokenType(): string
    {
        return $this->tokenType;
    }

    public function expiresAt(): ?int
    {
        return $this->expiresAt;
    }

    public function refreshToken(): ?string
    {
        return $this->refreshToken;
    }

    public function idToken(): ?string
    {
        return $this->idToken;
    }

    public function scope(): ?string
    {
        return $this->scope;
    }

    public function claims(): array
    {
        return $this->claims;
    }

    public function __debugInfo(): array
    {
        return [
            'accessToken' => '[redacted]',
            'tokenType' => $this->tokenType,
            'expiresAt' => $this->expiresAt,
            'refreshToken' => $this->refreshToken === null ? null : '[redacted]',
            'idToken' => $this->idToken === null ? null : '[redacted]',
            'scope' => $this->scope,
            'claims' => '[redacted]',
        ];
    }

    private static function requiredString(array $response, string $name): string
    {
        $value = $response[$name] ?? null;

        if (!is_string($value) || $value === '') {
            throw new ProtocolException('The token response is missing a required string member.');
        }

        return $value;
    }

    private static function optionalString(array $response, string $name): ?string
    {
        $value = $response[$name] ?? null;

        if ($value !== null && (!is_string($value) || $value === '')) {
            throw new ProtocolException('The token response contains an invalid optional member.');
        }

        return $value;
    }
}
