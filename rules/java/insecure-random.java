// Test cases for berite.java.insecure-random (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import java.security.SecureRandom;
import java.util.Random;

class Tokens {
    private static final Random RANDOM = new Random();
    private static final SecureRandom SECURE = new SecureRandom();

    String reset(User u) {
        // ruleid: berite.java.insecure-random
        String resetToken = Long.toHexString(RANDOM.nextLong());
        // ruleid: berite.java.insecure-random
        String smsCode = String.valueOf((int) (Math.random() * 1000000));
        // ruleid: berite.java.insecure-random
        u.apiKey = RandomStringUtils.randomAlphanumeric(32);
        // ok: berite.java.insecure-random
        String csrf = Long.toHexString(SECURE.nextLong());
        // ok: berite.java.insecure-random
        int delay = RANDOM.nextInt(100);
        // ok: berite.java.insecure-random
        String token = RandomStringUtils.secure().nextAlphanumeric(32);
        return resetToken;
    }

    String generateSessionId() {
        // ruleid: berite.java.insecure-random
        return Integer.toString(ThreadLocalRandom.current().nextInt());
    }

    String pickColor() {
        // ok: berite.java.insecure-random
        return COLORS[RANDOM.nextInt(COLORS.length)];
    }
}
