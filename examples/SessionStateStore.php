<?php

declare(strict_types=1);

namespace Alef\AlefId\Example;

use Alef\AlefId\AuthorizationTransaction;
use Alef\AlefId\StateStoreInterface;
use LogicException;

final class SessionStateStore implements StateStoreInterface
{
    public function __construct()
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            throw new LogicException('Start a secure server-side session before constructing the state store.');
        }
    }

    public function save(AuthorizationTransaction $transaction): void
    {
        if (!isset($_SESSION['alef_id_transactions']) || !is_array($_SESSION['alef_id_transactions'])) {
            $_SESSION['alef_id_transactions'] = [];
        }

        foreach ($_SESSION['alef_id_transactions'] as $key => $stored) {
            if (!$stored instanceof AuthorizationTransaction || $stored->expiresAt <= time()) {
                unset($_SESSION['alef_id_transactions'][$key]);
            }
        }

        if (count($_SESSION['alef_id_transactions']) >= 5) {
            throw new LogicException('Too many concurrent identity transactions.');
        }

        $_SESSION['alef_id_transactions'][$this->key($transaction->state)] = $transaction;
    }

    public function consume(string $state): ?AuthorizationTransaction
    {
        $key = $this->key($state);
        $transaction = $_SESSION['alef_id_transactions'][$key] ?? null;
        unset($_SESSION['alef_id_transactions'][$key]);

        if (!$transaction instanceof AuthorizationTransaction
            || $transaction->expiresAt <= time()
            || !hash_equals($transaction->state, $state)) {
            return null;
        }

        return $transaction;
    }

    private function key(string $state): string
    {
        return hash('sha256', $state);
    }
}
