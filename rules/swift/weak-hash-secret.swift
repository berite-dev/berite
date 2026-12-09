import CommonCrypto
import CryptoKit
import Foundation

extension String {
    var md5: String { "" }
}

func store(password: String, salt: Data, imageURL: String) {
    var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
    let pw = Data(password.utf8)
    // ruleid: berite.swift.weak-hash-secret
    _ = pw.withUnsafeBytes { CC_MD5($0.baseAddress, CC_LONG(password.utf8.count), &digest) }
    // ruleid: berite.swift.weak-hash-secret
    _ = Insecure.SHA1.hash(data: salt)
    // ruleid: berite.swift.weak-hash-secret
    let stored = password.md5
    // ok: berite.swift.weak-hash-secret
    let cacheKey = imageURL.md5
    // ok: berite.swift.weak-hash-secret
    _ = SHA256.hash(data: Data(password.utf8))
    // ok: berite.swift.weak-hash-secret
    _ = Insecure.MD5.hash(data: Data(imageURL.utf8))
    _ = (stored, cacheKey)
}
