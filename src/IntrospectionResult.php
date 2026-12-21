<?php

declare(strict_types=1);

namespace Alef\AlefId;

final class IntrospectionResult
{
    public function __construct(
        public readonly bool $active,
        private readonly array $claims,
    ) {
    }

    public function claims(): array
    {
        return $this->claims;
    }

    public function __debugInfo(): array
    {
        return ['active' => $this->active, 'claims' => '[redacted]'];
    }
}
