// Test cases for berite.apex.cookie-insecure (opengrep --test). AGPL-3.0, see LICENSE.
public with sharing class PrefsController {
    public void save() {
        // ruleid: berite.apex.cookie-insecure
        Cookie c = new Cookie('theme', 'dark', null, 3600, false);
        // ok: berite.apex.cookie-insecure
        Cookie s = new Cookie('session', 'x', null, 3600, true);
        ApexPages.currentPage().setCookies(new Cookie[]{ c, s });
    }
}
