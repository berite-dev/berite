// Test cases for berite.apex.weak-hash (opengrep --test). AGPL-3.0, see LICENSE.
public with sharing class Signer {
    public static String sign(String payload, Blob key) {
        // ruleid: berite.apex.weak-hash
        Blob h = Crypto.generateDigest('MD5', Blob.valueOf(payload));
        // ruleid: berite.apex.weak-hash
        Blob m = Crypto.generateMac('hmacMD5', Blob.valueOf(payload), key);
        // ok: berite.apex.weak-hash
        Blob s = Crypto.generateMac('hmacSHA256', Blob.valueOf(payload), key);
        return EncodingUtil.convertToHex(s);
    }
}
