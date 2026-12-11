// Test cases for berite.java.weak-cipher (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import javax.crypto.*;
import javax.crypto.spec.*;

class Crypto {
    void run(byte[] key) throws Exception {
        // ruleid: berite.java.weak-cipher
        Cipher a = Cipher.getInstance("DES/CBC/PKCS5Padding");
        // ruleid: berite.java.weak-cipher
        Cipher b = Cipher.getInstance("AES");
        // ruleid: berite.java.weak-cipher
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
        // ruleid: berite.java.weak-cipher
        Cipher d = Cipher.getInstance("RC4");
        // ruleid: berite.java.weak-cipher
        SecretKey k = KeyGenerator.getInstance("DESede").generateKey();
        // ok: berite.java.weak-cipher
        Cipher e = Cipher.getInstance("AES/GCM/NoPadding");
        // ok: berite.java.weak-cipher
        Cipher f = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        // ok: berite.java.weak-cipher
        SecretKeySpec s = new SecretKeySpec(key, "AES");
        // ruleid: berite.java.weak-cipher
        SecretKeySpec t = new SecretKeySpec(key, "Blowfish");
    }
}
