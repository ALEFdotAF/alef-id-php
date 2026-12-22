# ALEF ID PHP SDK — `alefdotaf/alef-id-php` (0.1.1)

**Package:** `alefdotaf/alef-id-php` · **Version:** `0.1.1` · **Runtime:** PHP 8.2+ · **License:** MIT

> **Status:** Local source and unit-test deliverable. Live ALEF ID interoperability, OIDC certification, and public package-registry publication are not claimed; see the verification and live-integration sections below.

## Package details

| Field | Value |
| --- | --- |
| Package | `alefdotaf/alef-id-php` |
| Version | `0.1.1` |
| Runtime | PHP 8.2+ |
| Product | ALEF ID OAuth 2.0 / OpenID Connect |
| Repository | `https://github.com/ALEFdotAF/alef-id-php` |
| Brand and login elements | [`BRAND.md`](BRAND.md) |
| License | MIT |

## Contents

- [Installation](#installation)
- [Public client: authorization code + PKCE](#public-client-authorization-code-pkce)
- [Confidential server client](#confidential-server-client)
- [Refresh, UserInfo, revocation, and introspection](#refresh-userinfo-revocation-and-introspection)
- [Logout](#logout)
- [Discovery and validation policy](#discovery-and-validation-policy)
- [State-store security contract](#state-store-security-contract)
- [Token and browser-storage security](#token-and-browser-storage-security)
- [Errors](#errors)
- [Tests and packaging](#tests-and-packaging)
- [License](#license)

## Installation

```bash
composer require alefdotaf/alef-id-php
composer require guzzlehttp/guzzle
```

The SDK requires PSR-7, PSR-17, and PSR-18 implementations. Guzzle is one maintained option and supplies all three through its PSR-7 package. `php-http/discovery` locates installed implementations automatically. You can instead inject a PSR-18 client, request factory, and stream factory into `AlefIdClient`.

Configure the HTTP client with finite connection and total timeouts. Disable redirects for endpoint calls. JWT signature verification and JWK parsing are performed by the maintained `firebase/php-jwt` library, not SDK-owned cryptography.

## Public client: authorization code + PKCE

A public client has no client secret. Use an exact HTTPS callback allowlist and an application-owned, server-side state store.

```php
use Alef\AlefId\AlefIdClient;
use Alef\AlefId\ClientConfig;
use Alef\AlefId\Example\SessionStateStore;
use GuzzleHttp\Client as HttpClient;
use GuzzleHttp\Psr7\HttpFactory;

session_set_cookie_params([
    'secure' => true,
    'httponly' => true,
    'samesite' => 'Lax',
    'path' => '/',
]);
session_start(['use_strict_mode' => true, 'use_only_cookies' => true]);

$config = new ClientConfig(
    issuer: getenv('ALEF_ID_ISSUER'),
    clientId: getenv('ALEF_ID_CLIENT_ID'),
    redirectUris: [getenv('ALEF_ID_REDIRECT_URI')],
    postLogoutRedirectUris: [getenv('ALEF_ID_LOGOUT_REDIRECT_URI')],
);
$http = new HttpClient([
    'connect_timeout' => 5.0,
    'timeout' => 10.0,
    'allow_redirects' => false,
]);
$factory = new HttpFactory();
$client = new AlefIdClient(
    $config,
    new SessionStateStore(),
    $http,
    $factory,
    $factory,
);

// Login endpoint:
$authorization = $client->createAuthorizationRequest();
header('Location: ' . $authorization->authorizationUrl, true, 302);
exit;

// Exact callback endpoint, in a separate request:
$tokens = $client->handleCallback($_GET);
session_regenerate_id(true);
$claims = $tokens->claims();
```

`createAuthorizationRequest()` stores the transaction before returning the URL. The caller only needs to redirect the browser. `handleCallback()` consumes state once, checks its expiry, rejects a mismatched callback `iss` when the provider returns one, exchanges the code with the original exact redirect and PKCE verifier, and validates the ID token before returning a `TokenSet`.

See [`examples/public-client.php`](examples/public-client.php) and [`examples/SessionStateStore.php`](examples/SessionStateStore.php) for the complete structure. Framework applications should adapt the store to their own server-side session/cache with atomic one-time consumption.

## Confidential server client

Read the secret from a secret manager or environment variable. Never expose it to JavaScript, native application bundles, templates, URLs, or logs.

```php
$config = ClientConfig::confidentialClient(
    getenv('ALEF_ID_ISSUER'),
    getenv('ALEF_ID_CLIENT_ID'),
    [getenv('ALEF_ID_REDIRECT_URI')],
    getenv('ALEF_ID_CLIENT_SECRET'),
);
```

Confidential requests use HTTP Basic client authentication. Public-client token and revocation requests carry only `client_id`. Introspection deliberately rejects public clients because it requires an authorized confidential client.

## Refresh, UserInfo, revocation, and introspection

```php
$refreshed = $client->refresh($tokens->refreshToken());

$userInfo = $client->userInfo(
    $refreshed->accessToken(),
    $claims['sub'],
);

$client->revoke($refreshed->accessToken(), 'access_token');

// Confidential clients only:
$result = $client->introspect($refreshed->accessToken());
$active = $result->active;
```

Only Bearer token responses are accepted. Refresh retains the prior refresh token when the server rotates access tokens without returning a new refresh token. If a refreshed ID token is returned, it is fully signature/issuer/audience/time validated; nonce is not re-checked on refresh. `userInfo()` requires the validated ID-token subject so the response subject is bound to the authenticated user.

## Logout

```php
$logoutUrl = $client->createLogoutUrl(
    getenv('ALEF_ID_LOGOUT_REDIRECT_URI'),
    $applicationGeneratedLogoutState,
);
header('Location: ' . $logoutUrl, true, 302);
exit;
```

Logout redirect URIs use their own exact allowlist. The SDK intentionally does not put `id_token_hint`, access tokens, or refresh tokens into logout URLs. The application must generate, store, and verify logout state using its own one-time server-side transaction mechanism.

## Discovery and validation policy

Discovery fetches `<issuer>/.well-known/openid-configuration` and requires an exact issuer match. A single trailing slash on the configured issuer is ignored. Authorization, token, JWKS, and advertised optional endpoints must use HTTPS. Plain HTTP is rejected except for loopback hosts (`localhost`, `127.0.0.1`, and `::1`) when `allowInsecureHttp: true` is explicitly configured for local development. Caller-supplied provider metadata is rechecked against the configured issuer and the same HTTPS rules before any endpoint is contacted.

ID-token validation requires:

- A supported asymmetric `alg`, a present `kid`, a matching unique signing JWKS key, and a valid signature. Encryption keys, symmetric `oct` keys, and unsupported `crit` headers are rejected.
- Exact `iss` against the configured issuer, an `aud` containing the configured client ID, and valid `azp` when multiple audiences or `azp` are present.
- Numeric `exp` and `iat`, valid expiry and not-in-the-future issue time, plus optional `nbf` validation. Configurable clock skew defaults to 30 seconds.
- A non-empty `sub`; authorization-code callbacks additionally require an exact nonce match.

JWKS is fetched for each validation in 0.1.0; no key cache is installed by default. Account for that latency and provider availability in application design. PSR response bodies are limited to 1 MiB. HTTP errors and OAuth errors do not include response bodies or token values.

## State-store security contract

`StateStoreInterface` is the production integration point. Implementations must:

- Keep state, nonce, and PKCE verifier server-side and confidential.
- Bind the transaction to the user's login session and configured callback.
- Enforce the transaction expiry and atomically consume it exactly once, including under concurrent callbacks.
- Use secure, HttpOnly, SameSite session cookies where applicable and prevent session fixation.

`InMemoryStateStore` is supplied only for tests and single-process local experiments. It is not shared across PHP requests or workers and must not be used as a production login store.

## Token and browser-storage security

The SDK has no token persistence layer and writes no logs. TokenSet debug output redacts access, refresh, and ID tokens as well as claims. Applications must still avoid `var_dump`, exception tracing around request payloads, access logs containing sensitive requests, and other accidental disclosure.

Keep tokens in an encrypted server-side credential store with least-privilege access. Do not put tokens in URLs, JavaScript-readable cookies, `localStorage`, `sessionStorage`, IndexedDB, or other default persistent browser storage. Use secure HttpOnly session cookies only for an opaque application session identifier. Rotate and revoke credentials according to provider policy.

## Errors

All SDK errors extend `Alef\AlefId\Exception\AlefIdException`:

- `ConfigurationException`: insecure or incomplete client/provider configuration.
- `DiscoveryException`: invalid or issuer-mismatched discovery metadata.
- `ProtocolException`: malformed responses, callback parameters, scopes, or token responses.
- `StateMismatchException`: unknown, expired, or replayed state.
- `TokenValidationException`: ID-token or UserInfo subject validation failure.
- `HttpException`: transport failure or non-OAuth HTTP error, with an optional status code.
- `OAuthServerException`: a sanitized OAuth error code and optional status code; error descriptions are not exposed.

## Tests and packaging

```bash
composer install
composer test
composer audit --no-interaction
composer validate --no-check-publish
composer archive --format=tar --dir=build
```

PHPUnit covers unit and adversarial security cases using generated test-only RSA keys and local PSR-18 response doubles. No external identity service is contacted by the test suite.

**Live integration: NOT RUN.** Passing local tests and a clean package installation do not establish live interoperability.

## License

MIT. See [`LICENSE`](LICENSE).
