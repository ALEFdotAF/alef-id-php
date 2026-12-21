<?php

declare(strict_types=1);

namespace Alef\AlefId\Exception;

final class HttpException extends AlefIdException
{
    public function __construct(
        string $message,
        public readonly ?int $statusCode = null,
    ) {
        parent::__construct($message);
    }
}
