<?php

declare(strict_types=1);

namespace Alef\AlefId;

use Alef\AlefId\Exception\TokenValidationException;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use stdClass;
use Throwable;

final class IdTokenValidator
{
    public function __construct(
        private readonly ClientConfig $config,
        private readonly HttpTransport $http,
        private readonly ClockInterface $clock,
    ) {
    }

    public function validate(#[\SensitiveParameter] string $idToken, ProviderMetadata $metadata, ?string $expectedNonce): array
    {
        if ($idToken === '' || strlen($idToken) > 32768) {
            throw new TokenValidationException('The ID token is empty or too large.');
        }

        $header = $this->header($idToken);
        $kid = $header['kid'] ?? null;
        $algorithm = $header['alg'] ?? null;

        if (array_key_exists('crit', $header)) {
            throw new TokenValidationException('The ID token contains unsupported critical header parameters.');
        }

        if (!is_string($kid) || $kid === '') {
            throw new TokenValidationException('The ID token must identify its signing key.');
        }

        if (!is_string($algorithm) || !in_array($algorithm, $this->config->allowedAlgorithms, true)) {
            throw new TokenValidationException('The ID token uses a disallowed signing algorithm.');
        }

        $jwks = $this->http->getJson($metadata->jwksUri);
        $this->validateKeyIds($jwks);
        $jwks['keys'] = $this->signingKeys($jwks['keys']);

        try {
            $keys = JWK::parseKeySet($jwks, $algorithm);
        } catch (Throwable) {
            throw new TokenValidationException('The provider returned an invalid JWKS document.');
        }

        if (!isset($keys[$kid])) {
            throw new TokenValidationException('The ID token signing key is not present in the provider JWKS.');
        }

        $previousLeeway = JWT::$leeway;
        $previousTimestamp = JWT::$timestamp;
        JWT::$leeway = $this->config->clockSkewSeconds;
        JWT::$timestamp = $this->clock->now();

        try {
            $payload = JWT::decode($idToken, [$kid => $keys[$kid]]);
        } catch (Throwable) {
            throw new TokenValidationException('The ID token signature or temporal claims are invalid.');
        } finally {
            JWT::$leeway = $previousLeeway;
            JWT::$timestamp = $previousTimestamp;
        }

        $claims = get_object_vars($payload);
        $this->validateClaims($claims, $this->config->issuer, $expectedNonce);

        return $claims;
    }

    private function header(string $idToken): array
    {
        $parts = explode('.', $idToken);

        if (count($parts) !== 3 || in_array('', $parts, true)) {
            throw new TokenValidationException('The ID token is malformed.');
        }

        try {
            $header = JWT::jsonDecode(JWT::urlsafeB64Decode($parts[0]));
        } catch (Throwable) {
            throw new TokenValidationException('The ID token header is malformed.');
        }

        if (!$header instanceof stdClass) {
            throw new TokenValidationException('The ID token header must be a JSON object.');
        }

        return get_object_vars($header);
    }

    private function validateKeyIds(array $jwks): void
    {
        $keys = $jwks['keys'] ?? null;

        if (!is_array($keys) || $keys === []) {
            throw new TokenValidationException('The provider JWKS contains no keys.');
        }

        $keyIds = [];

        foreach ($keys as $key) {
            $kid = is_array($key) ? ($key['kid'] ?? null) : null;

            if (!is_string($kid) || $kid === '' || isset($keyIds[$kid])) {
                throw new TokenValidationException('The provider JWKS contains missing or duplicate key IDs.');
            }

            $keyIds[$kid] = true;
        }
    }

    /**
     * @param list<mixed> $keys
     * @return list<array<string, mixed>>
     */
    private function signingKeys(array $keys): array
    {
        $signingKeys = [];

        foreach ($keys as $key) {
            if (!is_array($key)) {
                continue;
            }

            $kty = $key['kty'] ?? null;
            $use = $key['use'] ?? null;
            $keyOps = $key['key_ops'] ?? null;

            if ($kty === 'oct') {
                continue;
            }

            if ($use !== null && $use !== 'sig') {
                continue;
            }

            if (is_array($keyOps) && !in_array('verify', $keyOps, true)) {
                continue;
            }

            $signingKeys[] = $key;
        }

        if ($signingKeys === []) {
            throw new TokenValidationException('The provider JWKS contains no signing keys.');
        }

        return $signingKeys;
    }

    private function validateClaims(array $claims, string $issuer, ?string $expectedNonce): void
    {
        $now = $this->clock->now();
        $skew = $this->config->clockSkewSeconds;

        if (!isset($claims['iss']) || !is_string($claims['iss']) || !hash_equals($issuer, $claims['iss'])) {
            throw new TokenValidationException('The ID token issuer is invalid.');
        }

        if (!isset($claims['sub']) || !is_string($claims['sub']) || $claims['sub'] === '') {
            throw new TokenValidationException('The ID token subject is invalid.');
        }

        $this->validateAudience($claims);
        $this->validateNumericDate($claims, 'exp', true);
        $this->validateNumericDate($claims, 'iat', true);
        $this->validateNumericDate($claims, 'nbf', false);

        if ($claims['exp'] <= $now - $skew) {
            throw new TokenValidationException('The ID token has expired.');
        }

        if ($claims['iat'] > $now + $skew || (isset($claims['nbf']) && $claims['nbf'] > $now + $skew)) {
            throw new TokenValidationException('The ID token is not yet valid.');
        }

        if ($expectedNonce !== null) {
            $nonce = $claims['nonce'] ?? null;

            if (!is_string($nonce) || $nonce === '' || !hash_equals($expectedNonce, $nonce)) {
                throw new TokenValidationException('The ID token nonce is invalid.');
            }
        }
    }

    private function validateAudience(array $claims): void
    {
        $audience = $claims['aud'] ?? null;
        $audiences = is_string($audience) ? [$audience] : $audience;

        if (!is_array($audiences) || $audiences === []) {
            throw new TokenValidationException('The ID token audience is invalid.');
        }

        foreach ($audiences as $value) {
            if (!is_string($value) || $value === '') {
                throw new TokenValidationException('The ID token audience is invalid.');
            }
        }

        if (!in_array($this->config->clientId, $audiences, true)) {
            throw new TokenValidationException('The ID token was not issued to this client.');
        }

        $authorizedParty = $claims['azp'] ?? null;

        if ((count($audiences) > 1 || $authorizedParty !== null)
            && (!is_string($authorizedParty) || !hash_equals($this->config->clientId, $authorizedParty))) {
            throw new TokenValidationException('The ID token authorized party is invalid.');
        }
    }

    private function validateNumericDate(array $claims, string $name, bool $required): void
    {
        if (!array_key_exists($name, $claims)) {
            if ($required) {
                throw new TokenValidationException('The ID token is missing a required numeric date.');
            }

            return;
        }

        $value = $claims[$name];

        if ((!is_int($value) && !is_float($value)) || !is_finite((float) $value)) {
            throw new TokenValidationException('The ID token contains an invalid numeric date.');
        }
    }
}
