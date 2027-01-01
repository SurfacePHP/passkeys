package dev.surfacephp.plugins.passkeys;

import java.util.Base64;

final class Challenge {
    // Preview clients can call the native bridge without the PHP wrapper.
    static boolean valid(Object input) {
        return binary(input, 16, 1024);
    }

    static boolean binary(Object input, int min, int max) {
        if (!(input instanceof String)) return false;
        String value = (String) input;
        if (value.length() < min || value.length() > (max * 4 + 2) / 3) return false;
        try {
            byte[] bytes = Base64.getUrlDecoder().decode(value);
            return bytes.length >= min && bytes.length <= max &&
                    Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(value);
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }
}
