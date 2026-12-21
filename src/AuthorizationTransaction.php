<?php

declare(strict_types=1);

namespace Alef\AlefId;

final class AuthorizationTransaction
{
    public function __construct(
        public readonly string $state,
        public readonly string $nonce,
        public readonly string $codeVerifier,
        public readonly string $redirectUri,
        public readonly int $expiresAt,
    ) {
    }

    public function __debugInfo(): array
    {
        return [
            'state' => '[redacted]',
            'nonce' => '[redacted]',
            'codeVerifier' => '[redacted]',
            'redirectUri' => $this->redirectUri,
            'expiresAt' => $this->expiresAt,
        ];
    }
}
