<?php

declare(strict_types=1);

namespace Alef\AlefId;

use Alef\AlefId\Exception\ConfigurationException;
use Alef\AlefId\Exception\HttpException;
use Alef\AlefId\Exception\OAuthServerException;
use Alef\AlefId\Exception\ProtocolException;
use Http\Discovery\Psr17FactoryDiscovery;
use Http\Discovery\Psr18ClientDiscovery;
use JsonException;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Throwable;

final class HttpTransport
{
    private const MAX_RESPONSE_BYTES = 1048576;

    private readonly ClientInterface $httpClient;
    private readonly RequestFactoryInterface $requestFactory;
    private readonly StreamFactoryInterface $streamFactory;

    public function __construct(
        ?ClientInterface $httpClient = null,
        ?RequestFactoryInterface $requestFactory = null,
        ?StreamFactoryInterface $streamFactory = null,
        private readonly bool $allowInsecureHttp = false,
    ) {
        try {
            $this->httpClient = $httpClient ?? Psr18ClientDiscovery::find();
            $this->requestFactory = $requestFactory ?? Psr17FactoryDiscovery::findRequestFactory();
            $this->streamFactory = $streamFactory ?? Psr17FactoryDiscovery::findStreamFactory();
        } catch (Throwable) {
            throw new ConfigurationException('PSR-18 and PSR-17 implementations could not be discovered; install them or inject explicit implementations.');
        }
    }

    public function getJson(string $uri, #[\SensitiveParameter] ?string $bearerToken = null): array
    {
        UriValidator::validate($uri, $this->allowInsecureHttp);
        $headers = ['Accept' => 'application/json'];

        if ($bearerToken !== null) {
            $headers['Authorization'] = 'Bearer ' . $bearerToken;
        }

        $request = $this->requestFactory->createRequest('GET', $uri);

        return $this->json($this->send($request, $headers));
    }

    public function postFormForJson(string $uri, #[\SensitiveParameter] array $parameters, #[\SensitiveParameter] ?string $basicAuthorization = null): array
    {
        return $this->json($this->postForm($uri, $parameters, $basicAuthorization));
    }

    public function postFormWithoutContent(string $uri, #[\SensitiveParameter] array $parameters, #[\SensitiveParameter] ?string $basicAuthorization = null): void
    {
        $this->postForm($uri, $parameters, $basicAuthorization);
    }

    public function json(ResponseInterface $response): array
    {
        $body = $this->readBody($response);

        try {
            $decoded = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new ProtocolException('The server returned malformed JSON.');
        }

        if (!is_array($decoded) || ($decoded !== [] && array_is_list($decoded))) {
            throw new ProtocolException('The server must return a JSON object.');
        }

        return $decoded;
    }

    private function postForm(string $uri, #[\SensitiveParameter] array $parameters, #[\SensitiveParameter] ?string $basicAuthorization): ResponseInterface
    {
        UriValidator::validate($uri, $this->allowInsecureHttp);
        $body = http_build_query($parameters, '', '&', PHP_QUERY_RFC3986);
        $request = $this->requestFactory->createRequest('POST', $uri);
        $headers = [
            'Accept' => 'application/json',
            'Content-Type' => 'application/x-www-form-urlencoded',
            'Content-Length' => (string) strlen($body),
        ];

        if ($basicAuthorization !== null) {
            $headers['Authorization'] = $basicAuthorization;
        }

        return $this->send($request, $headers, $body);
    }

    /** @param array<string, string> $headers */
    private function send(RequestInterface $request, array $headers, ?string $body = null): ResponseInterface
    {
        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }

        if ($body !== null) {
            $request = $request->withBody($this->streamFactory->createStream($body));
        }

        try {
            $response = $this->httpClient->sendRequest($request);
        } catch (ClientExceptionInterface) {
            throw new HttpException('The HTTP request failed.');
        }

        $status = $response->getStatusCode();

        if ($status >= 200 && $status < 300) {
            return $response;
        }

        $error = $this->oauthError($response);

        if ($error !== null) {
            throw new OAuthServerException($error, $status);
        }

        throw new HttpException('The server returned an unsuccessful HTTP response.', $status);
    }

    private function oauthError(ResponseInterface $response): ?string
    {
        try {
            $body = $this->readBody($response);
            $decoded = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
            $error = is_array($decoded) ? ($decoded['error'] ?? null) : null;

            if (is_string($error) && preg_match('/^[A-Za-z0-9_.-]{1,100}$/D', $error) === 1) {
                return $error;
            }
        } catch (Throwable) {
            return null;
        }

        return null;
    }

    private function readBody(ResponseInterface $response): string
    {
        $length = $response->getHeaderLine('Content-Length');

        if ($length !== '' && ctype_digit($length) && (int) $length > self::MAX_RESPONSE_BYTES) {
            throw new ProtocolException('The server response exceeds the allowed size.');
        }

        $stream = $response->getBody();
        $body = '';

        while (!$stream->eof() && strlen($body) <= self::MAX_RESPONSE_BYTES) {
            $chunk = $stream->read(min(8192, self::MAX_RESPONSE_BYTES + 1 - strlen($body)));

            if ($chunk === '') {
                break;
            }

            $body .= $chunk;
        }

        if (strlen($body) > self::MAX_RESPONSE_BYTES) {
            throw new ProtocolException('The server response exceeds the allowed size.');
        }

        return $body;
    }
}
