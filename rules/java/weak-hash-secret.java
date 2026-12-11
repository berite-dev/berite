// Test cases for berite.java.weak-hash-secret (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import java.security.MessageDigest;
import org.apache.commons.codec.digest.DigestUtils;

class Passwords {
    String hashPassword(String raw) throws Exception {
        // ruleid: berite.java.weak-hash-secret
        MessageDigest md = MessageDigest.getInstance("MD5");
        return hex(md.digest(raw.getBytes()));
    }

    String store(User u) throws Exception {
        // ruleid: berite.java.weak-hash-secret
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        md.update(u.getPassword().getBytes());
        return hex(md.digest());
    }

    String etag(byte[] body) throws Exception {
        // ok: berite.java.weak-hash-secret
        MessageDigest md = MessageDigest.getInstance("MD5");
        return hex(md.digest(body));
    }

    String passwordHash(String raw) throws Exception {
        // ok: berite.java.weak-hash-secret
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return hex(md.digest(raw.getBytes()));
    }

    String token(String resetToken) {
        // ruleid: berite.java.weak-hash-secret
        return DigestUtils.md5Hex(resetToken);
    }

    String cacheKey(String url) {
        // ok: berite.java.weak-hash-secret
        return DigestUtils.md5Hex(url);
    }

    PasswordEncoder encoder() {
        // ruleid: berite.java.weak-hash-secret
        return NoOpPasswordEncoder.getInstance();
    }

    PasswordEncoder good() {
        // ok: berite.java.weak-hash-secret
        return new BCryptPasswordEncoder();
    }
}
