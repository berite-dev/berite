// Test cases for berite.kotlin.tls-verify-disabled (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import java.security.cert.X509Certificate
import javax.net.ssl.*
import okhttp3.OkHttpClient

class Http {
    fun trustAll(): SSLContext {
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            // ruleid: berite.kotlin.tls-verify-disabled
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf(tm), null)
        return ctx
    }

    fun client(): OkHttpClient = OkHttpClient.Builder()
        // ruleid: berite.kotlin.tls-verify-disabled
        .hostnameVerifier { _, _ -> true }
        .build()

    fun pinned(): OkHttpClient = OkHttpClient.Builder()
        // ok: berite.kotlin.tls-verify-disabled
        .hostnameVerifier { host, _ -> host == "api.example.com" }
        .build()
}

class PinningTrustManager : X509TrustManager {
    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}

    // ok: berite.kotlin.tls-verify-disabled
    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
        if (!pinned(chain[0])) throw CertificateException("not pinned")
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
}
