// Test cases for berite.apex.open-redirect (opengrep --test). AGPL-3.0, see LICENSE.
public with sharing class SaveController {
    public PageReference saveAndReturn() {
        String target = ApexPages.currentPage().getParameters().get('retURL');
        // ruleid: berite.apex.open-redirect
        PageReference ref = new PageReference(target);
        ref.setRedirect(true);
        return ref;
    }

    public PageReference toDetail() {
        String recordId = ApexPages.currentPage().getParameters().get('id');
        // ok: berite.apex.open-redirect
        return new PageReference('/apex/Detail?id=' + recordId);
    }

    public PageReference checked() {
        String target = ApexPages.currentPage().getParameters().get('retURL');
        if (target.startsWith('/') && !target.startsWith('//')) {
            // ok: berite.apex.open-redirect
            return new PageReference(target);
        }
        // ok: berite.apex.open-redirect
        return Page.Home;
    }

    public PageReference backToRecord() {
        String recordId = ApexPages.currentPage().getParameters().get('id');
        Contact c = [SELECT Id FROM Contact WHERE Id = :recordId];
        // ok: berite.apex.open-redirect
        PageReference toRecord = new PageReference('/' + c.Id);
        String back = Links.getInternalUrlPath(ApexPages.currentPage().getParameters().get('retURL'));
        // ok: berite.apex.open-redirect
        PageReference toBack = new PageReference(back);
        // ok: berite.apex.open-redirect
        PageReference edit = new PageReference('/' + c.Id + '/e?retURL=' + ApexPages.currentPage().getURL());
        // ruleid: berite.apex.open-redirect
        return new PageReference('/' + recordId);
    }

    public Id parentId { get; set; }

    public PageReference toParent() {
        parentId = ApexPages.currentPage().getParameters().get('id');
        Id other = ApexPages.currentPage().getParameters().get('other');
        // ok: berite.apex.open-redirect
        PageReference toOther = new PageReference('/' + other);
        // ok: berite.apex.open-redirect
        return new PageReference('/' + parentId);
    }
}
