<p align="center">
  <a href="https://github.com/SurfacePHP/surface"><img src="docs/banner.svg" alt="SurfacePHP Passkeys" width="100%"></a>
</p>

<p align="center"><strong>Passkeys via Android Credential Manager and Apple AuthenticationServices</strong></p>

<p align="center"><a href="LICENSE">MIT</a> · <a href="https://opencollective.com/surfacephp">Sponsor SurfacePHP</a></p>

Native passkey creation and sign-in using Android Credential Manager and
Apple AuthenticationServices. Requires a custom mobile build with SurfacePHP
0.5.0+ and a WebAuthn backend. No Surface Go support.

```sh
# Run inside your project with the private catalog configured.
surface plugin add passkeys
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

## Migration to 1.0.0

Rebuild your Android client when updating. The PHP API is unchanged. On
Android the bridge checks the request fields, response shape and matching
credential IDs, including the list supplied to `authenticate`. Handle
`invalid_request`, `invalid_credential`, `no_credential`, `busy`, `cancelled`,
`credential_manager_unavailable`, `registration_failed`, `authentication_failed`
and `timeout`. Closing the host cancels the Credential Manager request. Each
operation has a four-minute deadline; use a fresh challenge for a retry.

Rebuild the iOS and macOS app for the same deadline and allow-list checks.
Start sign-in from an active window (`no_presenter`). If the host closes,
pending authentication returns `host_closed`. Incomplete responses and IDs
outside a nonempty allow-list return `invalid_credential`. Keep server-side
verification in place.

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

For Linux and Windows, set `SURFACE_PASSKEYS_RP_ID=login.example.com` to
your own lowercase relying party domain for `surface run` and `surface build`.
The SDK packages this setting alongside the prebuilt plugin library. A custom
Cargo build may still pin the RP ID; conflicting settings fail. Windows uses
the foreground window and the system WebAuthn API. A missing system API
reports `Windows WebAuthn unavailable` on either operation; it does not prevent
the app from starting. Do not redistribute `webauthn.dll`. Linux requires libfido2 1.17 and a
single attached security key with built-in user verification; no PIN prompt
or account picker. Use only in trusted signed apps. The native client supplies
the HTTPS origin; it cannot establish app identity. Always verify the challenge,
RP, origin, flags and response on the server.
