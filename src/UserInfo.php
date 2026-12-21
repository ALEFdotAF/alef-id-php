<?php

declare(strict_types=1);

namespace Alef\AlefId;

use Alef\AlefId\Exception\ProtocolException;

final class UserInfo
{
    public function __construct(
        public readonly string $subject,
        private readonly array $claims,
    ) {
        if ($subject === '') {
            throw new ProtocolException('UserInfo must contain a non-empty subject.');
        }
    }

    public function claims(): array
    {
        return $this->claims;
    }

    public function __debugInfo(): array
    {
        return ['subject' => $this->subject, 'claims' => '[redacted]'];
    }
}
