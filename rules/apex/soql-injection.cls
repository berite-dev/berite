// Test cases for berite.apex.soql-injection (opengrep --test). AGPL-3.0, see LICENSE.
public with sharing class AccountSearchController {
    public List<Account> results { get; set; }

    public void search() {
        String name = ApexPages.currentPage().getParameters().get('name');
        // ruleid: berite.apex.soql-injection
        results = Database.query('SELECT Id, Name FROM Account WHERE Name = \'' + name + '\'');
        // ok: berite.apex.soql-injection
        results = Database.query('SELECT Id, Name FROM Account WHERE Name = \'' + String.escapeSingleQuotes(name) + '\'');
        // ok: berite.apex.soql-injection
        results = [SELECT Id, Name FROM Account WHERE Name = :name];
        // ok: berite.apex.soql-injection
        results = Database.queryWithBinds('SELECT Id FROM Account WHERE Name = :name', new Map<String, Object>{ 'name' => name }, AccessLevel.USER_MODE);
    }

    @AuraEnabled
    public static List<Account> find(String term, Integer max) {
        // ruleid: berite.apex.soql-injection
        return Database.query('SELECT Id FROM Account WHERE Name LIKE \'%' + term + '%\' LIMIT ' + max);
    }

    @AuraEnabled(cacheable=true)
    public static List<List<SObject>> lookup(String term) {
        // ruleid: berite.apex.soql-injection
        return Search.query('FIND \'' + term + '\' IN ALL FIELDS RETURNING Account(Id)');
    }

    @AuraEnabled
    public static List<Account> top(Integer max) {
        // ok: berite.apex.soql-injection
        return Database.query('SELECT Id FROM Account LIMIT ' + max);
    }

    @RemoteAction
    global static Database.QueryLocator batch(String whereClause) {
        // ruleid: berite.apex.soql-injection
        return Database.getQueryLocator('SELECT Id FROM Contact WHERE ' + whereClause);
    }

    private static final Pattern CLAUSE = Pattern.compile('^[A-Za-z_]+ = \'[A-Za-z ]*\'$');

    @AuraEnabled
    public static List<Contact> filtered(String clause, String other) {
        if (!CLAUSE.matcher(clause).matches()) {
            throw new AuraHandledException('Invalid filter');
        }
        // ok: berite.apex.soql-injection
        List<Contact> found = Database.query('SELECT Id FROM Contact WHERE ' + clause);
        // ruleid: berite.apex.soql-injection
        return Database.query('SELECT Id FROM Contact WHERE ' + other);
    }
}
