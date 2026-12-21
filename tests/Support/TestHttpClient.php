<?php

declare(strict_types=1);

namespace Alef\AlefId\Tests\Support;

use Nyholm\Psr7\Response;
use PHPUnit\Framework\Assert;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;

final class TestHttpClient implements ClientInterface
{
    /** @var list<ResponseInterface> */
    private array $responses = [];

    /** @var list<RequestInterface> */
    public array $requests = [];

    public function queueJson(array $payload, int $status = 200): void
    {
        $this->responses[] = new Response(
            $status,
            ['Content-Type' => 'application/json'],
            json_encode($payload, JSON_THROW_ON_ERROR),
        );
    }

    public function queueResponse(ResponseInterface $response): void
    {
        $this->responses[] = $response;
    }

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $this->requests[] = $request;

        if ($this->responses === []) {
            throw new RuntimeException('No queued response.');
        }

        return array_shift($this->responses);
    }

    public function assertOnlyRequest(): RequestInterface
    {
        Assert::assertCount(1, $this->requests);

        return $this->requests[0];
    }

    public static function formBody(RequestInterface $request): array
    {
        parse_str((string) $request->getBody(), $parsed);

        return $parsed;
    }
}
