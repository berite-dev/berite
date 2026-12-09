// Test cases for berite.apex.insecure-random (opengrep --test). AGPL-3.0, see LICENSE.
public with sharing class Invites {
    public static String generateInviteCode() {
        // ruleid: berite.apex.insecure-random
        Integer n = (Integer) Math.floor(Math.random() * 1000000);
        return String.valueOf(n);
    }

    public static void reset(User__c u) {
        // ruleid: berite.apex.insecure-random
        u.ResetToken__c = String.valueOf(Math.random());
        // ok: berite.apex.insecure-random
        u.ResetToken__c = EncodingUtil.convertToHex(Crypto.generateAesKey(128));
    }

    public static Integer jitter() {
        // ok: berite.apex.insecure-random
        Integer delay = (Integer) (Math.random() * 100);
        return delay;
    }
}
