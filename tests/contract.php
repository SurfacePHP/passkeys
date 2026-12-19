<?php

declare(strict_types=1);

use Surface\NativeRequest;
use Surface\Passkeys\Passkeys;

require ($argv[1] ?? dirname(__DIR__) . '/vendor/autoload.php');
require_once dirname(__DIR__) . '/src/Passkeys.php';

function surface_native_call(string $plugin, string $operation, string $payload): string
{
    global $calls;
    if ($plugin !== 'passkeys') {
        throw new LogicException('Invalid plugin ID');
    }
    $calls[] = [$operation, json_decode($payload, true, flags: JSON_THROW_ON_ERROR)];
    return '{"ok":true,"value":{"type":"public-key","id":"fixture"}}';
}

$calls = [];
$challenge = str_repeat('A', 43);
$domain = 'login.example.com';
foreach ([
    fn() => Passkeys::authenticate('https://example.com', $challenge),
    fn() => Passkeys::authenticate('127.0.0.1', $challenge),
    fn() => Passkeys::authenticate($domain, 'AQ'),
    fn() => Passkeys::authenticate($domain, $challenge . '='),
    fn() => Passkeys::authenticate($domain, $challenge, ['!']),
    fn() => Passkeys::authenticate($domain, $challenge, ['id' => 'AQ']),
    fn() => Passkeys::register($domain, 'Example', $challenge, '', 'user', 'Test'),
    fn() => Passkeys::register($domain, 'Example', $challenge, str_repeat('A', 88), 'user', 'Test'),
] as $invalid) {
    try {
        $invalid();
        throw new LogicException('Invalid input accepted');
    } catch (InvalidArgumentException) {
    }
}
$values = [];
foreach ([
    Passkeys::register($domain, 'Example', $challenge, 'AQ', 'user', 'Test'),
    Passkeys::authenticate($domain, $challenge, ['_w']),
    Passkeys::authenticate($domain, $challenge),
] as $request) {
    $request->then(function ($credential) use (&$values) { $values[] = $credential['id']; });
}
NativeRequest::tick();
if (array_column($calls, 0) !== ['register', 'authenticate', 'authenticate']
    || $calls[0][1]['rp']['id'] !== $domain || $calls[0][1]['user']['id'] !== 'AQ'
    || $calls[0][1]['authenticatorSelection']['userVerification'] !== 'required'
    || $calls[1][1]['challenge'] !== $challenge || $calls[1][1]['userVerification'] !== 'required'
    || $calls[1][1]['allowCredentials'] !== [['type' => 'public-key', 'id' => '_w']]
    || $calls[2][1]['allowCredentials'] !== [] || $values !== array_fill(0, 3, 'fixture')) {
    throw new LogicException('Unexpected passkey request or response');
}
echo "Passkeys PHP contract passed\n";
