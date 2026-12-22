<?php

declare(strict_types=1);

namespace Alef\AlefId;

final class InMemoryStateStore implements StateStoreInterface
{
    /** @var array<string, AuthorizationTransaction> */
    private array $transactions = [];

    public function save(AuthorizationTransaction $transaction): void
    {
        $this->transactions[$this->key($transaction->state)] = $transaction;
    }

    public function consume(string $state): ?AuthorizationTransaction
    {
        $key = $this->key($state);
        $transaction = $this->transactions[$key] ?? null;
        unset($this->transactions[$key]);

        if ($transaction === null || $transaction->expiresAt <= time() || !hash_equals($transaction->state, $state)) {
            return null;
        }

        return $transaction;
    }

    public function peek(string $state): ?AuthorizationTransaction
    {
        return $this->transactions[$this->key($state)] ?? null;
    }

    private function key(string $state): string
    {
        return hash('sha256', $state);
    }
}
