<?php

declare(strict_types=1);

namespace Surface\Passkeys;

use InvalidArgumentException;
use Surface\Native;
use Surface\NativeRequest;

final class Passkeys
{
    /** The server supplies the challenge and the opaque, stable user handle as base64url. */
    public static function register(
        string $rpId,
        string $rpName,
        string $challenge,
        string $userId,
        string $userName,
        string $displayName,
    ): NativeRequest {
        self::validate($rpId, $challenge);
        self::binary($userId, 1, 64);
        foreach ([$rpName, $userName, $displayName] as $name) {
            if (trim($name) === '' || strlen($name) > 256 || preg_match('/[\x00-\x1f]/', $name)) {
                throw new InvalidArgumentException('Invalid passkey display field.');
            }
        }
        return Native::request('passkeys', 'register', [
            'challenge' => $challenge,
            'rp' => ['id' => $rpId, 'name' => $rpName],
            'user' => ['id' => $userId, 'name' => $userName, 'displayName' => $displayName],
            'pubKeyCredParams' => [['type' => 'public-key', 'alg' => -7]],
            'authenticatorSelection' => [
                'residentKey' => 'required',
                'requireResidentKey' => true,
                'userVerification' => 'required',
            ],
            'attestation' => 'none',
        ]);
    }

    /** @param list<string> $credentialIds Leave empty for discoverable credentials. */
    public static function authenticate(string $rpId, string $challenge, array $credentialIds = []): NativeRequest
    {
        self::validate($rpId, $challenge);
        if (!array_is_list($credentialIds) || count($credentialIds) > 64) {
            throw new InvalidArgumentException('Expected a list of at most 64 credential IDs.');
        }
        $allowed = [];
        foreach ($credentialIds as $id) {
            self::binary($id, 1, 1023);
            $allowed[] = ['type' => 'public-key', 'id' => $id];
        }
        return Native::request('passkeys', 'authenticate', [
            'rpId' => $rpId,
            'challenge' => $challenge,
            'allowCredentials' => $allowed,
            'userVerification' => 'required',
        ]);
    }

    private static function validate(string $rpId, string $challenge): void
    {
        if (!str_contains($rpId, '.') || str_ends_with($rpId, '.') || strtolower($rpId) !== $rpId
            || filter_var($rpId, FILTER_VALIDATE_IP) || !filter_var($rpId, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) {
            throw new InvalidArgumentException('Expected a lowercase relying party domain.');
        }
        self::binary($challenge, 16, 1024);
    }

    private static function binary(string $value, int $min, int $max): void
    {
        $bytes = base64_decode(strtr($value, '-_', '+/'), true);
        if ($bytes === false || strlen($bytes) < $min || strlen($bytes) > $max
            || rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=') !== $value) {
            throw new InvalidArgumentException('Invalid unpadded base64url value or byte length.');
        }
    }
}
