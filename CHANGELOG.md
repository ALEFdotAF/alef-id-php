# Changelog

All notable changes to this package are documented here. The format follows Keep a Changelog and this package uses Semantic Versioning.

## [0.1.1] - 2026-12-22

### Fixed

- Recheck caller-supplied provider metadata against the configured issuer and HTTPS endpoint rules before contacting token, JWKS, UserInfo, or logout URLs.
- Reject authorization callbacks whose `iss` parameter is present and does not match the configured issuer.
- Require the validated ID-token subject when calling UserInfo.
- Apply the injected clock to ID-token signature/time validation.
- Accept IPv6 loopback HTTP (`[::1]`) when insecure local development is explicitly enabled.
- Normalize a trailing slash on the configured issuer so discovery can succeed.
- Reject ID tokens with unsupported `crit` headers and JWKS entries that are not signing keys.

### Security

- Regenerated the example session ID after a successful login callback.

## [0.1.0] - 2026-11-29

### Added

- Independently installable Composer library for PHP 8.2 and later.
- PSR-18 HTTP and PSR-17 request/stream factory injection with automatic discovery.
- OpenID Provider discovery with exact issuer matching, endpoint validation, and S256 capability checks.
- Authorization-code URL generation using random state and nonce, exact redirect allowlists, and S256 PKCE.
- One-time expiring state-store interface and a non-production in-memory implementation.
- Authorization-code exchange, refresh, UserInfo, token revocation, confidential-client introspection, and logout URL creation.
- ID-token signature, `kid`, algorithm, issuer, audience, authorized party, expiry, issue time, not-before time, and nonce validation using `firebase/php-jwt`.
- Typed configuration, transport, OAuth, protocol, state, and token-validation errors.
- Response-size limits, token-safe error messages, and redacted value-object debug output.
- PHPUnit unit/security tests and Composer archive metadata.

### Security

- Public clients cannot be configured with a client secret.
- Tokens are never placed in SDK-generated URLs and are sent only in form bodies or authorization headers.
- Introspection is restricted to confidential clients using HTTP Basic authentication.
- Symmetric JWT algorithms and implicit/hybrid response types are not accepted.

### Verification boundary

- Live ALEF ID integration was not run.
