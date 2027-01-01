package dev.surfacephp.plugins.passkeys;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Validate the bridge contract. The relying party must verify the ceremony. */
final class CredentialData {
    private static boolean domain(Object value) {
        if (!(value instanceof String)) return false;
        String name = (String)value;
        if (name.length() > 253 || !name.contains(".") || name.matches("[0-9.]+")) return false;
        for (String label : name.split("\\.", -1)) {
            if (!label.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")) return false;
        }
        return true;
    }

    private static boolean text(Object value) {
        return value instanceof String && !((String)value).trim().isEmpty()
                && ((String)value).length() <= 256 && !((String)value).matches("(?s).*\\p{Cntrl}.*");
    }

    static boolean valid(JSONObject input, boolean register) {
        if (!Challenge.valid(input.opt("challenge"))) return false;
        if (register) {
            JSONObject rp = input.optJSONObject("rp");
            JSONObject user = input.optJSONObject("user");
            JSONObject selection = input.optJSONObject("authenticatorSelection");
            JSONArray algorithms = input.optJSONArray("pubKeyCredParams");
            JSONObject item = algorithms != null && algorithms.length() == 1 ? algorithms.optJSONObject(0) : null;
            return rp != null && domain(rp.opt("id")) && text(rp.opt("name"))
                && user != null && Challenge.binary(user.opt("id"), 1, 64)
                && text(user.opt("name")) && text(user.opt("displayName"))
                && selection != null && "required".equals(selection.opt("userVerification"))
                && "required".equals(selection.opt("residentKey")) && Boolean.TRUE.equals(selection.opt("requireResidentKey"))
                && "none".equals(input.opt("attestation")) && item != null
                && "public-key".equals(item.opt("type")) && Integer.valueOf(-7).equals(item.opt("alg"));
        }
        JSONArray allowed = input.optJSONArray("allowCredentials");
        if (!domain(input.opt("rpId")) || !"required".equals(input.opt("userVerification"))
                || allowed == null || allowed.length() > 64) return false;
        for (int i = 0; i < allowed.length(); i++) {
            JSONObject item = allowed.optJSONObject(i);
            if (item == null || !"public-key".equals(item.opt("type")) || !Challenge.binary(item.opt("id"), 1, 1023))
                return false;
        }
        return true;
    }

    static JSONObject response(String json, JSONArray allowed) throws JSONException {
        if (json == null || json.length() > 256 * 1024) return null;
        JSONObject credential = new JSONObject(json);
        Object id = credential.opt("id");
        if (!"public-key".equals(credential.opt("type")) || !Challenge.binary(id, 1, 1023)
                || !id.equals(credential.opt("rawId"))) return null;
        JSONObject value = credential.optJSONObject("response");
        if (value == null || !Challenge.binary(value.opt("clientDataJSON"), 1, 65536)) return null;
        if (allowed == null)
            return Challenge.binary(value.opt("attestationObject"), 1, 131072) ? credential : null;
        if (!Challenge.binary(value.opt("authenticatorData"), 1, 65536)
                || !Challenge.binary(value.opt("signature"), 1, 8192)) return null;
        if (allowed.length() == 0) return credential;
        for (int i = 0; i < allowed.length(); i++) {
            if (id.equals(allowed.getJSONObject(i).opt("id"))) return credential;
        }
        return null;
    }
}
