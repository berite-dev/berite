// Test cases for berite.apex.without-sharing-entry-point (opengrep --test). AGPL-3.0, see LICENSE.
public without sharing class CaseAdminController {
    @AuraEnabled
    // ruleid: berite.apex.without-sharing-entry-point
    public static List<Case> openCases() {
        return [SELECT Id, Subject FROM Case WHERE IsClosed = false];
    }

    @AuraEnabled(cacheable=true)
    // ruleid: berite.apex.without-sharing-entry-point
    public static Integer countCases() {
        return [SELECT COUNT() FROM Case];
    }

    // ok: berite.apex.without-sharing-entry-point
    private static void recalc() {
    }
}

public with sharing class CaseController {
    @AuraEnabled
    // ok: berite.apex.without-sharing-entry-point
    public static List<Case> myCases() {
        return [SELECT Id FROM Case WITH USER_MODE];
    }
}
