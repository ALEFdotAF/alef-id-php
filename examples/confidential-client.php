<?php

declare(strict_types=1);

use Alef\AlefId\AlefIdClient;
use Alef\AlefId\ClientConfig;
use Alef\AlefId\IntrospectionResult;
use Alef\AlefId\StateStoreInterface;
use GuzzleHttp\Client as HttpClient;
use GuzzleHttp\Psr7\HttpFactory;

require dirname(__DIR__) . '/vendor/autoload.php';

function requiredConfidentialEnvironment(string $name): string
{
    $value = getenv($name);

    if ($value === false || $value === '') {
        throw new RuntimeException('Required identity configuration is missing.');
    }

    return $value;
}

function confidentialAlefIdClient(StateStoreInterface $stateStore): AlefIdClient
{
    $config = ClientConfig::confidentialClient(
        requiredConfidentialEnvironment('ALEF_ID_ISSUER'),
        requiredConfidentialEnvironment('ALEF_ID_CLIENT_ID'),
        [requiredConfidentialEnvironment('ALEF_ID_REDIRECT_URI')],
        requiredConfidentialEnvironment('ALEF_ID_CLIENT_SECRET'),
    );
    $http = new HttpClient([
        'connect_timeout' => 5.0,
        'timeout' => 10.0,
        'allow_redirects' => false,
    ]);
    $factory = new HttpFactory();

    return new AlefIdClient($config, $stateStore, $http, $factory, $factory);
}

function inspectAlefIdToken(AlefIdClient $client, string $token): IntrospectionResult
{
    return $client->introspect($token);
}
