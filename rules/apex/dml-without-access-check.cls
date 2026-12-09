// Test cases for berite.apex.dml-without-access-check (opengrep --test). AGPL-3.0, see LICENSE.
public with sharing class ContactController {
    @AuraEnabled
    public static Contact create(Contact c) {
        // ruleid: berite.apex.dml-without-access-check
        insert c;
        return c;
    }

    @AuraEnabled
    public static void rename(Id contactId, String lastName) {
        // ruleid: berite.apex.dml-without-access-check
        Database.update(new Contact(Id = contactId, LastName = lastName));
    }

    @AuraEnabled
    public static Contact createChecked(Contact c) {
        if (Schema.sObjectType.Contact.isCreateable()) {
            // ok: berite.apex.dml-without-access-check
            insert c;
        }
        return c;
    }

    @AuraEnabled
    public static void createAsUser(Contact c) {
        // ok: berite.apex.dml-without-access-check
        Database.insert(c, AccessLevel.USER_MODE);
    }

    @AuraEnabled
    public static void createStripped(List<Contact> rows) {
        SObjectAccessDecision d = Security.stripInaccessible(AccessType.CREATABLE, rows);
        // ok: berite.apex.dml-without-access-check
        insert d.getRecords();
    }

    @HttpPost
    global static void upload(List<Contact> rows) {
        if (!AccessGuard.canCreate(rows[0])) {
            return;
        }
        // ok: berite.apex.dml-without-access-check
        insert rows;
        // ok: berite.apex.dml-without-access-check
        update rows;
    }

    @AuraEnabled
    public static void createAfterGuard(Contact c) {
        // ruleid: berite.apex.dml-without-access-check
        insert c;
    }

    public static void internalJob(List<Contact> rows) {
        // ok: berite.apex.dml-without-access-check
        update rows;
    }

    private static void checkFieldPermissions() {
        Guard.checkFieldPermissions();
    }

    /**
     * @description Removes the row the user picked to delete
     */
    @AuraEnabled
    public static void removeRow(Id rowId) {
        Boolean allowed = Perms.getInstance().canDelete(Contact.SObjectType);
        if (!allowed) {
            throw new AuraHandledException('No access');
        }
        // ok: berite.apex.dml-without-access-check
        delete new Contact(Id = rowId);
    }

    @AuraEnabled
    public static void dismissAlert(Boolean seen) {
        App_Settings__c settings = App_Settings__c.getInstance(UserInfo.getUserId());
        settings.Alert_Seen__c = seen;
        // ok: berite.apex.dml-without-access-check
        upsert settings;
    }
}
