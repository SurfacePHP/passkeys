<p align="center">
  <a href="https://github.com/SurfacePHP/surface"><img src="docs/banner.svg" alt="SurfacePHP Passkeys" width="100%"></a>
</p>

<p align="center"><strong>Passkeys via Android Credential Manager and Apple AuthenticationServices</strong></p>

<p align="center">
  <a href="https://packagist.org/packages/surfacephp/passkeys"><img alt="Packagist downloads" src="https://img.shields.io/packagist/dt/surfacephp/passkeys?style=flat-square&amp;logo=packagist"></a>
</p>

<p align="center"><a href="LICENSE">MIT</a> · <a href="https://opencollective.com/surfacephp">Sponsor SurfacePHP</a></p>

Native passkey creation and sign-in using Android Credential Manager and
Apple AuthenticationServices. Requires a custom mobile build with SurfacePHP
0.5.0+ and a WebAuthn backend. No Surface Go support.

```sh
composer require surfacephp/passkeys
```

## Domain association

* Android: publish `https://login.example.com/.well-known/assetlinks.json`
  with the `delegate_permission/common.get_login_creds` relation, application
  ID and signing certificate SHA-256 fingerprint. Configure the server with
  the expected Android app origin for the appropriate signing certificate.
* iOS: enable Associated Domains on the app ID and add
  `webcredentials:login.example.com` to `com.apple.developer.associated-domains`
  in your signing entitlements. Publish `/.well-known/apple-app-site-association`
  with your team and bundle identifier under `webcredentials.apps`.

Use your own domain and serve both association files over HTTPS without redirects.

## Usage

```php
use Surface\Passkeys\Passkeys;

// During enrollment, after authenticating the account:
Passkeys::register(
    'login.example.com', 'Example', $registrationChallenge,
    $opaqueUserHandle, $userName, $displayName
)->then($verifyRegistration, $handleError);

// Later, in a separate login flow:
Passkeys::authenticate('login.example.com', $loginChallenge)
    ->then($verifyAssertion, $handleError);
```

Use closures and handle synchronous exceptions. The success callback receives
a WebAuthn credential array. Forward it over HTTPS to the corresponding server
endpoint. A client callback alone does not establish a session.

The server must generate a fresh, unpredictable, single-use challenge per
ceremony, bind it to the session and enforce expiry. Pass binary fields as
unpadded base64url: challenges (16–1024 bytes), stable opaque user handles
(1–64 bytes) and optional credential IDs. For username-first login pass a
list of credential IDs as the third argument to `authenticate`.

Use a maintained WebAuthn library to verify origin, RP ID, challenge, operation,
user verification, signature and account binding. Registration requests
discoverable ES256 credentials with no attestation. Enforce unique credential
IDs server-side. This version does not request extensions, registration
exclusion lists or external hardware keys on iOS.

Run `php tests/contract.php /path/to/surface/autoload.php` for the PHP
contract with a fake host. Device checks require signed apps, domain
associations and a real WebAuthn backend.


## Additional platforms

macOS 13+: build with `bash native/macos/build.sh /absolute/path/libsurface_plugin_passkeys.dylib`. Sign the app with Associated Domains (`webcredentials:`) for the relying party and include its team and bundle ID in the website association file. Use an active window. Server verification remains mandatory.


## Desktop support

Build native/linux or native/windows with `SURFACE_PASSKEYS_RP_ID=login.example.com cargo build --release` for your own domain. The relying party is fixed at compile time. Windows uses the foreground window and WebAuthn API. Linux requires libfido2 1.17 development headers and a single attached security key with built-in user verification; no PIN prompt or account picker. Use only in trusted signed apps. The native client supplies the HTTPS origin; it is not proof of app identity. Always verify the challenge, RP, origin, flags and response on the server.
