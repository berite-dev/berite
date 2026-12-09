// Test cases for berite.java.tls-verify-disabled (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import java.security.cert.X509Certificate;
import javax.net.ssl.*;

class Http {
    SSLContext trustAll() throws Exception {
        // ruleid: berite.java.tls-verify-disabled
        TrustManager[] tms = new TrustManager[] {new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] chain, String authType) { }
            public void checkServerTrusted(X509Certificate[] chain, String authType) { }
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }};
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tms, null);
        return ctx;
    }

    void hosts() {
        // ruleid: berite.java.tls-verify-disabled
        HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> true);
        // ok: berite.java.tls-verify-disabled
        HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> hostname.equals("api.example.com"));
    }

    CloseableHttpClient client() throws Exception {
        return HttpClients.custom()
            // ruleid: berite.java.tls-verify-disabled
            .setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE)
            // ruleid: berite.java.tls-verify-disabled
            .setSSLContext(SSLContexts.custom().loadTrustMaterial(null, TrustAllStrategy.INSTANCE).build())
            .build();
    }

    HostnameVerifier verifier() {
        // ruleid: berite.java.tls-verify-disabled
        return new HostnameVerifier() {
            public boolean verify(String host, SSLSession session) { return true; }
        };
    }
}

class PinningTrustManager implements X509TrustManager {
    public void checkClientTrusted(X509Certificate[] chain, String authType) { }

    // ok: berite.java.tls-verify-disabled
    public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        if (!pinned(chain[0])) throw new CertificateException("not pinned");
    }

    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
}

class LazyTrustManager implements X509TrustManager {
    public void checkClientTrusted(X509Certificate[] chain, String authType) { }

    // ruleid: berite.java.tls-verify-disabled
    public void checkServerTrusted(X509Certificate[] chain, String authType) { }

    public X509Certificate[] getAcceptedIssuers() { return null; }
}
