package dev.surfacephp.plugins.passkeys;

import android.app.Activity;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import androidx.credentials.*;
import androidx.credentials.exceptions.*;
import dev.surfacephp.app.SurfacePlugin;
import java.util.function.Consumer;
import org.json.JSONException;
import org.json.JSONObject;

public final class Passkeys implements SurfacePlugin {
    private Pending active;

    private static JSONObject result(String json, String error) {
        if (json != null) {
            try {
                return new JSONObject().put("ok", true).put("value", new JSONObject(json));
            } catch (JSONException invalid) {
                error = "invalid_credential";
            }
        }
        try {
            return new JSONObject().put("ok", false).put("error", error);
        } catch (JSONException impossible) {
            throw new AssertionError(impossible);
        }
    }

    private final class Pending {
        final Consumer<JSONObject> done;
        final CancellationSignal signal = new CancellationSignal();
        final Handler main = new Handler(Looper.getMainLooper());
        final Runnable timeout = () -> {
            finish(null, "timeout");
            signal.cancel();
        };

        Pending(Consumer<JSONObject> done) {
            this.done = done;
            main.postDelayed(timeout, 240000);
        }

        void finish(String json, String error) {
            if (active != this) return;
            active = null;
            main.removeCallbacks(timeout);
            done.accept(result(json, error));
        }
    }

    @Override public void call(Activity host, String op, JSONObject args, Consumer<JSONObject> done) {
        if (("register".equals(op) || "authenticate".equals(op)) && !Challenge.valid(args.opt("challenge"))) {
            done.accept(result(null, "invalid_request"));
            return;
        }
        if (active != null) { done.accept(result(null, "busy")); return; }
        Pending request = new Pending(done);
        active = request;
        try {
            CredentialManager manager = CredentialManager.create(host);
            if ("register".equals(op)) {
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
            } else if ("authenticate".equals(op)) {
                GetCredentialRequest options = new GetCredentialRequest.Builder()
                        .addCredentialOption(new GetPublicKeyCredentialOption(args.toString())).build();
                manager.getCredentialAsync(host, options, request.signal, host.getMainExecutor(),
                        new CredentialManagerCallback<GetCredentialResponse, GetCredentialException>() {
                    @Override public void onResult(GetCredentialResponse response) {
                        Credential credential = response.getCredential();
                        if (credential instanceof PublicKeyCredential) {
                            request.finish(((PublicKeyCredential) credential).getAuthenticationResponseJson(), null);
                        } else request.finish(null, "invalid_credential");
                    }
                    @Override public void onError(GetCredentialException error) {
                        request.finish(null, error instanceof GetCredentialCancellationException ? "cancelled"
                                : error instanceof NoCredentialException ? "no_credential" : "authentication_failed");
                    }
                });
            } else request.finish(null, "unknown_operation");
        } catch (RuntimeException error) {
            request.finish(null, "credential_manager_unavailable");
        }
    }
}
