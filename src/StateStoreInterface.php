<?php

declare(strict_types=1);

namespace Alef\AlefId;

interface StateStoreInterface
{
    public function save(AuthorizationTransaction $transaction): void;

    public function consume(string $state): ?AuthorizationTransaction;
}
