package dev.surfacephp.plugins.passkeys;

import java.util.Base64;

final class Challenge {
    // Preview clients can call the native bridge without the PHP wrapper.
    static boolean valid(Object input) {
        if (!(input instanceof String)) return false;
        String value = (String) input;
        if (value.length() < 22 || value.length() > 1366) return false;
        try {
            byte[] bytes = Base64.getUrlDecoder().decode(value);
            return bytes.length >= 16 && bytes.length <= 1024 &&
                    Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(value);
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }
}
