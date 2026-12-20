package dev.surfacephp.plugins.passkeys;

import java.util.Base64;

public final class ChallengeTest {
    public static void main(String[] args) {
        for (int size : new int[]{0, 1, 15, 16, 17, 32, 1024, 1025}) {
            String value = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[size]);
            if (Challenge.valid(value) != (size >= 16 && size <= 1024)) throw new AssertionError(size);
            if (Challenge.valid(value + "=")) throw new AssertionError("padding");
        }
        for (Object invalid : new Object[]{null, 12, "", "AAAAAAAAAAAAAAAAAAAAAB", "AAAAAAAAAAAAAAAAAAAAA+"}) {
            if (Challenge.valid(invalid)) throw new AssertionError("invalid challenge accepted");
        }
    }
}
