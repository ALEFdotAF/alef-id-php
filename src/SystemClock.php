<?php

declare(strict_types=1);

namespace Alef\AlefId;

final class SystemClock implements ClockInterface
{
    public function now(): int
    {
        return time();
    }
}
