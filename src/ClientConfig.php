<?php

declare(strict_types=1);

namespace Alef\AlefId;

use Alef\AlefId\Exception\ConfigurationException;

final class ClientConfig
{
    private const ASYMMETRIC_ALGORITHMS = [
        'ES256', 'ES384', 'EdDSA', 'PS256',
        'RS256', 'RS384', 'RS512',
    ];

    /**
     * @param non-empty-list<string> $redirectUris
     * @param list<string> $postLogoutRedirectUris
     * @param non-empty-list<string> $allowedAlgorithms
     */
    public readonly string $issuer;

    public function __construct(
        string $issuer,
        public readonly string $clientId,
        public readonly array $redirectUris,
        #[\SensitiveParameter] public readonly ?string $clientSecret = null,
        public readonly array $postLogoutRedirectUris = [],
        public readonly bool $allowInsecureHttp = false,
        public readonly int $stateTtlSeconds = 600,
        public readonly int $clockSkewSeconds = 30,
        public readonly array $allowedAlgorithms = ['RS256', 'RS384', 'RS512', 'PS256', 'ES256', 'ES384', 'EdDSA'],
    ) {
        UriValidator::validate($issuer, $allowInsecureHttp, false);
        $this->issuer = rtrim($issuer, '/');

        if ($clientId === '' || strlen($clientId) > 255 || $clientSecret === '') {
            throw new ConfigurationException('The client ID is invalid or the client secret is empty.');
        }

        if ($redirectUris === [] || !array_is_list($redirectUris) || !array_is_list($postLogoutRedirectUris)) {
            throw new ConfigurationException('Redirect URIs must be supplied as lists, with at least one callback.');
        }

        foreach ([...$redirectUris, ...$postLogoutRedirectUris] as $uri) {
            if (!is_string($uri)) {
                throw new ConfigurationException('Redirect URIs must be strings.');
            }
            UriValidator::validate($uri, $allowInsecureHttp);
        }

        if (count($redirectUris) !== count(array_unique($redirectUris))
            || count($postLogoutRedirectUris) !== count(array_unique($postLogoutRedirectUris))) {
            throw new ConfigurationException('Redirect URI allowlists must contain unique values.');
        }

        if ($stateTtlSeconds < 30 || $stateTtlSeconds > 3600 || $clockSkewSeconds < 0 || $clockSkewSeconds > 300) {
            throw new ConfigurationException('State TTL or clock skew is outside the allowed range.');
        }

        if ($allowedAlgorithms === [] || !array_is_list($allowedAlgorithms)) {
            throw new ConfigurationException('At least one JWT algorithm must be configured as a list.');
        }

        foreach ($allowedAlgorithms as $algorithm) {
            if (!is_string($algorithm)) {
                throw new ConfigurationException('JWT algorithms must be strings.');
            }
        }

        if (array_diff($allowedAlgorithms, self::ASYMMETRIC_ALGORITHMS) !== []) {
            throw new ConfigurationException('Only explicitly supported asymmetric JWT algorithms are allowed.');
        }
    }

    /** @param non-empty-list<string> $redirectUris */
    public static function publicClient(
        string $issuer,
        string $clientId,
        array $redirectUris,
        #[\SensitiveParameter] ?string $clientSecret = null,
    ): self {
        if ($clientSecret !== null) {
            throw new ConfigurationException('Public clients must not be configured with a client secret.');
        }

        return new self($issuer, $clientId, $redirectUris);
    }

    /** @param non-empty-list<string> $redirectUris */
    public static function confidentialClient(
        string $issuer,
        string $clientId,
        array $redirectUris,
        #[\SensitiveParameter] string $clientSecret,
    ): self {
        if ($clientSecret === '') {
            throw new ConfigurationException('Confidential clients require a non-empty client secret.');
        }

        return new self($issuer, $clientId, $redirectUris, $clientSecret);
    }

    public function isPublic(): bool
    {
        return $this->clientSecret === null;
    }

    public function __debugInfo(): array
    {
        return [
            'issuer' => $this->issuer,
            'clientId' => $this->clientId,
            'redirectUris' => $this->redirectUris,
            'clientSecret' => $this->clientSecret === null ? null : '[redacted]',
            'postLogoutRedirectUris' => $this->postLogoutRedirectUris,
            'allowInsecureHttp' => $this->allowInsecureHttp,
            'stateTtlSeconds' => $this->stateTtlSeconds,
            'clockSkewSeconds' => $this->clockSkewSeconds,
            'allowedAlgorithms' => $this->allowedAlgorithms,
        ];
    }

    public function discoveryUrl(): string
    {
        return rtrim($this->issuer, '/') . '/.well-known/openid-configuration';
    }

    public function assertRedirectUri(string $redirectUri): void
    {
        $this->assertExactUri($redirectUri, $this->redirectUris, 'redirect');
    }

    public function assertPostLogoutRedirectUri(string $redirectUri): void
    {
        $this->assertExactUri($redirectUri, $this->postLogoutRedirectUris, 'post-logout redirect');
    }

    /** @param list<string> $allowed */
    private function assertExactUri(string $uri, array $allowed, string $kind): void
    {
        foreach ($allowed as $candidate) {
            if (hash_equals($candidate, $uri)) {
                return;
            }
        }

        throw new ConfigurationException(sprintf('The %s URI does not exactly match the configured allowlist.', $kind));
    }
}
