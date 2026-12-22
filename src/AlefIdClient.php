<?php

declare(strict_types=1);

namespace Alef\AlefId;

use Alef\AlefId\Exception\ConfigurationException;
use Alef\AlefId\Exception\OAuthServerException;
use Alef\AlefId\Exception\ProtocolException;
use Alef\AlefId\Exception\StateMismatchException;
use Alef\AlefId\Exception\TokenValidationException;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;

final class AlefIdClient
{
    private const RESERVED_AUTHORIZATION_PARAMETERS = [
        'response_type', 'client_id', 'redirect_uri', 'scope', 'state', 'nonce',
        'code_challenge', 'code_challenge_method', 'client_secret',
        'access_token', 'refresh_token', 'id_token', 'id_token_hint', 'token', 'token_type_hint',
    ];

    private readonly HttpTransport $http;
    private readonly ClockInterface $clock;

    public function __construct(
        private readonly ClientConfig $config,
        private readonly StateStoreInterface $stateStore,
        ?ClientInterface $httpClient = null,
        ?RequestFactoryInterface $requestFactory = null,
        ?StreamFactoryInterface $streamFactory = null,
        ?ClockInterface $clock = null,
    ) {
        $this->http = new HttpTransport($httpClient, $requestFactory, $streamFactory, $config->allowInsecureHttp);
        $this->clock = $clock ?? new SystemClock();
    }

    public function discover(): ProviderMetadata
    {
        return ProviderMetadata::fromArray(
            $this->http->getJson($this->config->discoveryUrl()),
            $this->config,
        );
    }

    /**
     * @param list<string> $scopes
     * @param array<string, string> $parameters
     */
    public function createAuthorizationRequest(
        ?string $redirectUri = null,
        array $scopes = ['openid', 'profile', 'email'],
        array $parameters = [],
        ?ProviderMetadata $metadata = null,
    ): AuthorizationRequest {
        $redirectUri ??= $this->singleConfiguredRedirect();
        $this->config->assertRedirectUri($redirectUri);
        $metadata = $this->resolveMetadata($metadata);
        $this->validateScopes($scopes);

        if (!in_array('openid', $scopes, true)) {
            throw new ProtocolException('The openid scope is required.');
        }

        foreach ($parameters as $name => $value) {
            if (!is_string($name) || $name === '' || !is_string($value) || strlen($value) > 2048) {
                throw new ProtocolException('Additional authorization parameters must be non-empty strings.');
            }

            if (in_array(strtolower($name), self::RESERVED_AUTHORIZATION_PARAMETERS, true)) {
                throw new ProtocolException('Security-sensitive authorization parameters are managed by the SDK.');
            }
        }

        $state = Pkce::base64Url(random_bytes(32));
        $nonce = Pkce::base64Url(random_bytes(32));
        $verifier = Pkce::verifier();
        $transaction = new AuthorizationTransaction(
            $state,
            $nonce,
            $verifier,
            $redirectUri,
            $this->clock->now() + $this->config->stateTtlSeconds,
        );
        $this->stateStore->save($transaction);

        $query = array_merge($parameters, [
            'response_type' => 'code',
            'client_id' => $this->config->clientId,
            'redirect_uri' => $redirectUri,
            'scope' => implode(' ', $scopes),
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => Pkce::challenge($verifier),
            'code_challenge_method' => 'S256',
        ]);
        $separator = str_contains($metadata->authorizationEndpoint, '?') ? '&' : '?';

        return new AuthorizationRequest(
            $metadata->authorizationEndpoint . $separator . http_build_query($query, '', '&', PHP_QUERY_RFC3986),
            $state,
        );
    }

    /** @param array<string, mixed> $callbackParameters */
    public function handleCallback(#[\SensitiveParameter] array $callbackParameters, ?ProviderMetadata $metadata = null): TokenSet
    {
        if (isset($callbackParameters['error'])) {
            if (isset($callbackParameters['state']) && is_string($callbackParameters['state'])) {
                $this->stateStore->consume($callbackParameters['state']);
            }

            $this->assertCallbackIssuer($callbackParameters);

            $error = $callbackParameters['error'];
            $error = is_string($error) && preg_match('/^[A-Za-z0-9_.-]{1,100}$/D', $error) === 1
                ? $error
                : 'invalid_response';
            throw new OAuthServerException($error);
        }

        $code = $callbackParameters['code'] ?? null;
        $state = $callbackParameters['state'] ?? null;

        if (!is_string($code) || $code === '' || strlen($code) > 8192 || !is_string($state) || $state === '' || strlen($state) > 512) {
            throw new ProtocolException('The callback must contain valid authorization code and state parameters.');
        }

        $transaction = $this->stateStore->consume($state);

        if ($transaction === null
            || $transaction->expiresAt <= $this->clock->now()
            || !hash_equals($transaction->state, $state)) {
            throw new StateMismatchException('The authorization transaction is unknown, expired, or already used.');
        }

        $this->assertCallbackIssuer($callbackParameters);

        $metadata = $this->resolveMetadata($metadata);
        $response = $this->tokenRequest($metadata->tokenEndpoint, [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $transaction->redirectUri,
            'code_verifier' => $transaction->codeVerifier,
        ]);
        $idToken = $response['id_token'] ?? null;

        if (!is_string($idToken) || $idToken === '') {
            throw new ProtocolException('The OpenID Connect token response must contain an ID token.');
        }

        $claims = $this->validateIdToken($idToken, $transaction->nonce, $metadata);

        return TokenSet::fromArray($response, $claims, $this->clock->now());
    }

    public function validateIdToken(
        #[\SensitiveParameter] string $idToken,
        ?string $expectedNonce,
        ?ProviderMetadata $metadata = null,
    ): array {
        $metadata = $this->resolveMetadata($metadata);

        return (new IdTokenValidator($this->config, $this->http, $this->clock))
            ->validate($idToken, $metadata, $expectedNonce);
    }

    /** @param null|list<string> $scopes */
    public function refresh(
        #[\SensitiveParameter] string $refreshToken,
        ?array $scopes = null,
        ?ProviderMetadata $metadata = null,
    ): TokenSet {
        $this->assertToken($refreshToken);
        $metadata = $this->resolveMetadata($metadata);
        $parameters = [
            'grant_type' => 'refresh_token',
            'refresh_token' => $refreshToken,
        ];

        if ($scopes !== null) {
            $this->validateScopes($scopes);
            $parameters['scope'] = implode(' ', $scopes);
        }

        $response = $this->tokenRequest($metadata->tokenEndpoint, $parameters);
        $response['refresh_token'] ??= $refreshToken;
        $claims = [];

        if (isset($response['id_token'])) {
            if (!is_string($response['id_token']) || $response['id_token'] === '') {
                throw new ProtocolException('The refreshed ID token is invalid.');
            }

            $claims = $this->validateIdToken($response['id_token'], null, $metadata);
        }

        return TokenSet::fromArray($response, $claims, $this->clock->now());
    }

    public function userInfo(
        #[\SensitiveParameter] string $accessToken,
        ?string $expectedSubject = null,
        ?ProviderMetadata $metadata = null,
    ): UserInfo {
        $this->assertToken($accessToken);

        if (!is_string($expectedSubject) || $expectedSubject === '') {
            throw new ProtocolException('The validated ID token subject is required to bind the UserInfo response.');
        }

        $metadata = $this->resolveMetadata($metadata);
        $endpoint = $this->requireEndpoint($metadata->userinfoEndpoint, 'UserInfo');
        $claims = $this->http->getJson($endpoint, $accessToken);
        $subject = $claims['sub'] ?? null;

        if (!is_string($subject) || $subject === '') {
            throw new ProtocolException('The UserInfo response must contain a non-empty subject.');
        }

        if (!hash_equals($expectedSubject, $subject)) {
            throw new TokenValidationException('The UserInfo subject does not match the validated ID token subject.');
        }

        return new UserInfo($subject, $claims);
    }

    public function revoke(
        #[\SensitiveParameter] string $token,
        ?string $tokenTypeHint = null,
        ?ProviderMetadata $metadata = null,
    ): void {
        $this->assertToken($token);
        $metadata = $this->resolveMetadata($metadata);
        $endpoint = $this->requireEndpoint($metadata->revocationEndpoint, 'Token revocation');
        $parameters = ['token' => $token];

        if ($tokenTypeHint !== null) {
            $parameters['token_type_hint'] = $this->validateTokenTypeHint($tokenTypeHint);
        }

        $this->sendClientAuthenticatedRequest($endpoint, $parameters, false);
    }

    public function introspect(#[\SensitiveParameter] string $token, ?ProviderMetadata $metadata = null): IntrospectionResult
    {
        $this->assertToken($token);

        if ($this->config->isPublic()) {
            throw new ConfigurationException('Token introspection requires an authorized confidential client.');
        }

        $metadata = $this->resolveMetadata($metadata);
        $endpoint = $this->requireEndpoint($metadata->introspectionEndpoint, 'Token introspection');
        $claims = $this->sendClientAuthenticatedRequest($endpoint, ['token' => $token], true);

        if (!is_bool($claims['active'] ?? null)) {
            throw new ProtocolException('The introspection response must contain a boolean active member.');
        }

        return new IntrospectionResult($claims['active'], $claims);
    }

    public function createLogoutUrl(
        ?string $postLogoutRedirectUri = null,
        ?string $state = null,
        ?ProviderMetadata $metadata = null,
    ): string {
        $metadata = $this->resolveMetadata($metadata);
        $endpoint = $this->requireEndpoint($metadata->endSessionEndpoint, 'Logout');
        $query = ['client_id' => $this->config->clientId];

        if ($postLogoutRedirectUri !== null) {
            $this->config->assertPostLogoutRedirectUri($postLogoutRedirectUri);
            $query['post_logout_redirect_uri'] = $postLogoutRedirectUri;
        }

        if ($state !== null) {
            if (preg_match('/^[A-Za-z0-9._~-]{16,256}$/D', $state) !== 1) {
                throw new ProtocolException('Logout state must be 16-256 unreserved characters.');
            }

            $query['state'] = $state;
        }

        $separator = str_contains($endpoint, '?') ? '&' : '?';

        return $endpoint . $separator . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    private function tokenRequest(string $endpoint, #[\SensitiveParameter] array $parameters): array
    {
        return $this->sendClientAuthenticatedRequest($endpoint, $parameters, true);
    }

    private function sendClientAuthenticatedRequest(string $endpoint, #[\SensitiveParameter] array $parameters, bool $json): array
    {
        $authorization = null;

        if ($this->config->isPublic()) {
            $parameters['client_id'] = $this->config->clientId;
        } else {
            $credentials = rawurlencode($this->config->clientId) . ':' . rawurlencode((string) $this->config->clientSecret);
            $authorization = 'Basic ' . base64_encode($credentials);
        }

        if ($json) {
            return $this->http->postFormForJson($endpoint, $parameters, $authorization);
        }

        $this->http->postFormWithoutContent($endpoint, $parameters, $authorization);

        return [];
    }

    private function singleConfiguredRedirect(): string
    {
        if (count($this->config->redirectUris) !== 1) {
            throw new ConfigurationException('Select an exact redirect URI when more than one is configured.');
        }

        return $this->config->redirectUris[0];
    }

    /** @param list<string> $scopes */
    private function validateScopes(array $scopes): void
    {
        if ($scopes === [] || !array_is_list($scopes)) {
            throw new ProtocolException('Scopes must be supplied as a non-empty list.');
        }

        foreach ($scopes as $scope) {
            if (!is_string($scope) || preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+$/D', $scope) !== 1) {
                throw new ProtocolException('A scope contains invalid characters.');
            }
        }

        if (count($scopes) !== count(array_unique($scopes))) {
            throw new ProtocolException('Scopes must be unique.');
        }
    }

    private function assertToken(#[\SensitiveParameter] string $token): void
    {
        if ($token === '' || strlen($token) > 32768 || preg_match('/[\x00-\x20\x7f]/', $token) === 1) {
            throw new ProtocolException('A token is empty, too long, or contains invalid characters.');
        }
    }

    private function validateTokenTypeHint(string $hint): string
    {
        if (!in_array($hint, ['access_token', 'refresh_token'], true)) {
            throw new ProtocolException('The token type hint is unsupported.');
        }

        return $hint;
    }

    private function requireEndpoint(?string $endpoint, string $operation): string
    {
        if ($endpoint === null) {
            throw new ConfigurationException(sprintf('%s is not advertised by this provider.', $operation));
        }

        return $endpoint;
    }

    private function resolveMetadata(?ProviderMetadata $metadata): ProviderMetadata
    {
        $metadata ??= $this->discover();
        $metadata->assertCompatibleWith($this->config);

        return $metadata;
    }

    /** @param array<string, mixed> $callbackParameters */
    private function assertCallbackIssuer(array $callbackParameters): void
    {
        if (!array_key_exists('iss', $callbackParameters)) {
            return;
        }

        $issuer = $callbackParameters['iss'];

        if (!is_string($issuer) || $issuer === '' || !hash_equals($this->config->issuer, $issuer)) {
            throw new ProtocolException('The callback issuer is invalid.');
        }
    }
}
