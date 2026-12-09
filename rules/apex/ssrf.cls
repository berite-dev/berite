// Test cases for berite.apex.ssrf (opengrep --test). AGPL-3.0, see LICENSE.
public with sharing class WebhookService {
    @AuraEnabled
    public static Integer ping(String url, String orderId) {
        HttpRequest req = new HttpRequest();
        // ruleid: berite.apex.ssrf
        req.setEndpoint(url);
        // ok: berite.apex.ssrf
        req.setEndpoint('callout:Orders_API/orders/' + EncodingUtil.urlEncode(orderId, 'UTF-8'));
        // ok: berite.apex.ssrf
        req.setEndpoint('https://api.example.test/orders/' + orderId);
        req.setMethod('GET');
        return new Http().send(req).getStatusCode();
    }
}
