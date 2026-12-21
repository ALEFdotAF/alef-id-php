<?php

declare(strict_types=1);

namespace Alef\AlefId;

interface ClockInterface
{
    public function now(): int;
}
