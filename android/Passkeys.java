package dev.surfacephp.plugins.passkeys;

import android.app.Activity;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import androidx.credentials.*;
import androidx.credentials.exceptions.*;
import dev.surfacephp.app.SurfacePlugin;
import java.util.function.Consumer;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

public final class Passkeys implements SurfacePlugin {
    private Pending active;
    private boolean destroyed;

    private static JSONObject result(JSONObject value, String error) {
        try {
            if (value != null) return new JSONObject().put("ok", true).put("value", value);
            return new JSONObject().put("ok", false).put("error", error);
        } catch (JSONException impossible) {
            throw new AssertionError(impossible);
        }
    }

    private final class Pending {
        Consumer<JSONObject> done;
        final JSONArray allowed;
        final CancellationSignal signal = new CancellationSignal();
        final Handler main = new Handler(Looper.getMainLooper());
        final Runnable timeout = () -> cancel("timeout");

        Pending(Consumer<JSONObject> done, JSONArray allowed) {
            this.done = done;
            this.allowed = allowed;
            main.postDelayed(timeout, 240000);
        }

        void cancel(String reason) {
            if (active != this) return;
            finish(null, reason);
            try { signal.cancel(); } catch (RuntimeException ignored) {}
        }

        void finish(String json, String error) {
            if (active != this) return;
            active = null;
            main.removeCallbacks(timeout);
            JSONObject value = null;
            if (error == null) {
                try { value = CredentialData.response(json, allowed); }
                catch (JSONException | RuntimeException invalid) { /* Omit response data. */ }
                if (value == null) error = "invalid_credential";
            }
            Consumer<JSONObject> callback = done;
            done = null;
            callback.accept(result(value, error));
        }
    }

    @Override public void onHostDestroyed() {
        destroyed = true;
        if (active != null) active.cancel("cancelled");
    }

    @Override public void call(Activity host, String op, JSONObject args, Consumer<JSONObject> done) {
        if (destroyed) { done.accept(result(null, "cancelled")); return; }
        boolean registration = "register".equals(op);
        if (!registration && !"authenticate".equals(op)) { done.accept(result(null, "unknown_operation")); return; }
        if (!CredentialData.valid(args, registration)) {
            done.accept(result(null, "invalid_request"));
            return;
        }
        if (active != null) { done.accept(result(null, "busy")); return; }
        Pending request = new Pending(done, registration ? null : args.optJSONArray("allowCredentials"));
        active = request;
        try {
            CredentialManager manager = CredentialManager.create(host);
            if (registration) {
                manager.createCredentialAsync(host, new CreatePublicKeyCredentialRequest(args.toString()),
                        request.signal, host.getMainExecutor(),
                        new CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException>() {
                    @Override public void onResult(CreateCredentialResponse response) {
                        if (response instanceof CreatePublicKeyCredentialResponse) {
                            request.finish(((CreatePublicKeyCredentialResponse) response).getRegistrationResponseJson(), null);
                        } else request.finish(null, "invalid_credential");
                    }
                    @Override public void onError(CreateCredentialException error) {
                        request.finish(null, error instanceof CreateCredentialCancellationException
                                ? "cancelled" : "registration_failed");
                    }
                });
            } else {
                GetCredentialRequest options = new GetCredentialRequest.Builder()
                        .addCredentialOption(new GetPublicKeyCredentialOption(args.toString())).build();
                manager.getCredentialAsync(host, options, request.signal, host.getMainExecutor(),
                        new CredentialManagerCallback<GetCredentialResponse, GetCredentialException>() {
                    @Override public void onResult(GetCredentialResponse response) {
                        Credential credential = response == null ? null : response.getCredential();
                        if (credential instanceof PublicKeyCredential) {
                            request.finish(((PublicKeyCredential) credential).getAuthenticationResponseJson(), null);
                        } else request.finish(null, "invalid_credential");
                    }
                    @Override public void onError(GetCredentialException error) {
                        request.finish(null, error instanceof GetCredentialCancellationException ? "cancelled"
                                : error instanceof NoCredentialException ? "no_credential" : "authentication_failed");
                    }
                });
            }
        } catch (RuntimeException | LinkageError error) {
            request.finish(null, "credential_manager_unavailable");
        }
    }
}
