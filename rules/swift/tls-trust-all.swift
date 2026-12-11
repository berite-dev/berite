import Alamofire
import Foundation
import NIOSSL

class TrustAll: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        // ruleid: berite.swift.tls-trust-all
        completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
    }
}

class Checked: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let trust = challenge.protectionSpace.serverTrust, SecTrustEvaluateWithError(trust, nil) else {
            return completionHandler(.cancelAuthenticationChallenge, nil)
        }
        // ok: berite.swift.tls-trust-all
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
}

func sessions() {
    // ruleid: berite.swift.tls-trust-all
    let manager = ServerTrustManager(evaluators: ["api.example.com": DisabledTrustEvaluator()])
    // ok: berite.swift.tls-trust-all
    let pinned = ServerTrustManager(evaluators: ["api.example.com": DefaultTrustEvaluator()])
    var tls = TLSConfiguration.makeClientConfiguration()
    // ruleid: berite.swift.tls-trust-all
    tls.certificateVerification = .none
    // ok: berite.swift.tls-trust-all
    tls.certificateVerification = .fullVerification
    _ = (manager, pinned, tls)
}
