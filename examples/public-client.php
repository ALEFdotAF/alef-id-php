<?php

declare(strict_types=1);

use Alef\AlefId\AlefIdClient;
use Alef\AlefId\ClientConfig;
use Alef\AlefId\Example\SessionStateStore;
use Alef\AlefId\TokenSet;
use GuzzleHttp\Client as HttpClient;
use GuzzleHttp\Psr7\HttpFactory;

require dirname(__DIR__) . '/vendor/autoload.php';
require __DIR__ . '/SessionStateStore.php';

function requiredEnvironment(string $name): string
{
    $value = getenv($name);

    if ($value === false || $value === '') {
        throw new RuntimeException('Required identity configuration is missing.');
    }

    return $value;
}

session_set_cookie_params([
    'secure' => true,
    'httponly' => true,
    'samesite' => 'Lax',
    'path' => '/',
]);
session_start(['use_strict_mode' => true, 'use_only_cookies' => true]);

$config = new ClientConfig(
    issuer: requiredEnvironment('ALEF_ID_ISSUER'),
    clientId: requiredEnvironment('ALEF_ID_CLIENT_ID'),
    redirectUris: [requiredEnvironment('ALEF_ID_REDIRECT_URI')],
    postLogoutRedirectUris: [requiredEnvironment('ALEF_ID_LOGOUT_REDIRECT_URI')],
);
$http = new HttpClient([
    'connect_timeout' => 5.0,
    'timeout' => 10.0,
    'allow_redirects' => false,
]);
$factory = new HttpFactory();
$client = new AlefIdClient($config, new SessionStateStore(), $http, $factory, $factory);

function redirectToAlefId(AlefIdClient $client): never
{
    $authorization = $client->createAuthorizationRequest();
    header('Location: ' . $authorization->authorizationUrl, true, 302);
    exit;
}

function completeAlefIdLogin(AlefIdClient $client): TokenSet
{
    $tokens = $client->handleCallback($_GET);
    session_regenerate_id(true);

    return $tokens;
}
