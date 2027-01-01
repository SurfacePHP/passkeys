Set `SURFACE_PASSKEYS_RP_ID=login.example.com` to your own domain when building
the application. A custom library may also pin the same domain at compile time.
Windows requires the foreground window and a system WebAuthn API with
cancellation support. When this API is absent the plugin loads and reports
`Windows WebAuthn unavailable`. Do not ship `webauthn.dll` with the app.
Always verify the challenge, RP, origin, flags and response on the server.

Build with `cargo build --release --manifest-path native/windows/Cargo.toml`. Install the library in the SDK plugin cache for this target.
