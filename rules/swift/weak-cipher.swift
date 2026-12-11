import CommonCrypto
import CryptoKit
import Foundation

func encrypt(_ data: Data, key: Data) throws -> Data {
    var out = Data(count: data.count + kCCBlockSizeDES)
    var moved = 0
    let status = CCCrypt(CCOperation(kCCEncrypt),
                         // ruleid: berite.swift.weak-cipher
                         CCAlgorithm(kCCAlgorithmDES),
                         // ruleid: berite.swift.weak-cipher
                         CCOptions(kCCOptionPKCS7Padding | kCCOptionECBMode),
                         (key as NSData).bytes, kCCKeySizeDES, nil,
                         (data as NSData).bytes, data.count,
                         out.withUnsafeMutableBytes { $0.baseAddress }, out.count, &moved)
    _ = status
    // ok: berite.swift.weak-cipher
    let sealed = try AES.GCM.seal(data, using: SymmetricKey(data: key))
    // ok: berite.swift.weak-cipher
    let alg = CCAlgorithm(kCCAlgorithmAES)
    _ = (sealed, alg)
    return out
}
