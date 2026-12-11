// Test cases for berite.apex.hardcoded-credentials (opengrep --test). AGPL-3.0, see LICENSE.
public with sharing class ErpClient {
    // ruleid: berite.apex.hardcoded-credentials
    private static final String API_KEY = 'k29Xq81LmPw0Tb7Kd2Vn';

    public HttpResponse fetch() {
        HttpRequest req = new HttpRequest();
        // ruleid: berite.apex.hardcoded-credentials
        req.setHeader('Authorization', 'Basic ' + EncodingUtil.base64Encode(Blob.valueOf('integration:Erp2024pass')));
        // ruleid: berite.apex.hardcoded-credentials
        req.setHeader('Authorization', 'Bearer 7f9a8b6c5d4e3f2a1b0c9d8e');
        // ok: berite.apex.hardcoded-credentials
        req.setHeader('Authorization', 'Bearer ' + getToken());
        // ok: berite.apex.hardcoded-credentials
        req.setHeader('Authorization', 'Basic {!$Credential.AuthorizationHeaderValue}');
        // ok: berite.apex.hardcoded-credentials
        req.setEndpoint('callout:Erp_API/orders');
        return new Http().send(req);
    }
}
