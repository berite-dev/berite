// Test cases for berite.scala.tls-verify-disabled (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import java.security.cert.X509Certificate
import javax.net.ssl._

object TrustAll extends X509TrustManager {
  def checkClientTrusted(chain: Array[X509Certificate], authType: String): Unit = ()
  // ruleid: berite.scala.tls-verify-disabled
  def checkServerTrusted(chain: Array[X509Certificate], authType: String): Unit = ()
  def getAcceptedIssuers: Array[X509Certificate] = Array.empty
}

object AnyHost extends HostnameVerifier {
  // ruleid: berite.scala.tls-verify-disabled
  def verify(host: String, session: SSLSession): Boolean = true
}

object Pinned extends X509TrustManager {
  def checkClientTrusted(chain: Array[X509Certificate], authType: String): Unit = ()
  // ok: berite.scala.tls-verify-disabled
  def checkServerTrusted(chain: Array[X509Certificate], authType: String): Unit =
    if (!pinned(chain(0))) throw new CertificateException("not pinned")
  def getAcceptedIssuers: Array[X509Certificate] = Array.empty
}

object Client {
  // ruleid: berite.scala.tls-verify-disabled
  HttpsURLConnection.setDefaultHostnameVerifier((h: String, s: SSLSession) => true)
}
