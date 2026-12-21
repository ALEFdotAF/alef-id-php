<?php

declare(strict_types=1);

namespace Alef\AlefId\Exception;

final class OAuthServerException extends ProtocolException
{
    public function __construct(
        private readonly string $error,
        public readonly ?int $statusCode = null,
    ) {
        parent::__construct('The authorization server rejected the request.');
    }

    public function oauthError(): string
    {
        return $this->error;
    }
}
