<?php

declare(strict_types=1);

namespace Alef\AlefId;

use Alef\AlefId\Exception\ConfigurationException;
use Alef\AlefId\Exception\DiscoveryException;

final class ProviderMetadata
{
    public function __construct(
        public readonly string $issuer,
        public readonly string $authorizationEndpoint,
        public readonly string $tokenEndpoint,
        public readonly string $jwksUri,
        public readonly ?string $userinfoEndpoint = null,
        public readonly ?string $revocationEndpoint = null,
        public readonly ?string $introspectionEndpoint = null,
        public readonly ?string $endSessionEndpoint = null,
    ) {
    }

    public static function fromArray(array $document, ClientConfig $config): self
    {
        $issuer = self::requiredString($document, 'issuer');

        if (!hash_equals($config->issuer, $issuer)) {
            throw new DiscoveryException('The discovered issuer does not exactly match the configured issuer.');
        }

        if (isset($document['code_challenge_methods_supported'])) {
            $methods = $document['code_challenge_methods_supported'];

            if (!is_array($methods) || !in_array('S256', $methods, true)) {
                throw new DiscoveryException('The provider does not advertise S256 PKCE support.');
            }
        }

        try {
            $values = [];
            foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $name) {
                $values[$name] = self::requiredString($document, $name);
                UriValidator::validate($values[$name], $config->allowInsecureHttp);
            }

            foreach (['userinfo_endpoint', 'revocation_endpoint', 'introspection_endpoint', 'end_session_endpoint'] as $name) {
                $values[$name] = self::optionalString($document, $name);

                if ($values[$name] !== null) {
                    UriValidator::validate($values[$name], $config->allowInsecureHttp);
                }
            }
        } catch (ConfigurationException $exception) {
            throw new DiscoveryException('The discovery document contains an invalid endpoint.');
        }

        $metadata = new self(
            $issuer,
            $values['authorization_endpoint'],
            $values['token_endpoint'],
            $values['jwks_uri'],
            $values['userinfo_endpoint'],
            $values['revocation_endpoint'],
            $values['introspection_endpoint'],
            $values['end_session_endpoint'],
        );
        $metadata->assertCompatibleWith($config);

        return $metadata;
    }

    public function assertCompatibleWith(ClientConfig $config): void
    {
        if (!hash_equals($config->issuer, $this->issuer)) {
            throw new DiscoveryException('The discovered issuer does not exactly match the configured issuer.');
        }

        try {
            foreach ([$this->authorizationEndpoint, $this->tokenEndpoint, $this->jwksUri] as $uri) {
                UriValidator::validate($uri, $config->allowInsecureHttp);
            }

            foreach ([$this->userinfoEndpoint, $this->revocationEndpoint, $this->introspectionEndpoint, $this->endSessionEndpoint] as $uri) {
                if ($uri !== null) {
                    UriValidator::validate($uri, $config->allowInsecureHttp);
                }
            }
        } catch (ConfigurationException) {
            throw new DiscoveryException('The discovery document contains an invalid endpoint.');
        }
    }

    private static function requiredString(array $document, string $name): string
    {
        $value = $document[$name] ?? null;

        if (!is_string($value) || $value === '') {
            throw new DiscoveryException('The discovery document is missing a required string member.');
        }

        return $value;
    }

    private static function optionalString(array $document, string $name): ?string
    {
        if (!array_key_exists($name, $document)) {
            return null;
        }

        $value = $document[$name];

        if (!is_string($value) || $value === '') {
            throw new DiscoveryException('The discovery document contains an invalid optional member.');
        }

        return $value;
    }
}
