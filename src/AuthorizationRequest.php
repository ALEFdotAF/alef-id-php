<?php

declare(strict_types=1);

namespace Alef\AlefId;

final class AuthorizationRequest
{
    public function __construct(
        public readonly string $authorizationUrl,
        public readonly string $state,
    ) {
    }
}
