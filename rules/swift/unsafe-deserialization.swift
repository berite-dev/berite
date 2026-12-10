import Foundation

func load(_ data: Data, path: String) throws {
    // ruleid: berite.swift.unsafe-deserialization
    let a = NSKeyedUnarchiver.unarchiveObject(with: data)
    // ruleid: berite.swift.unsafe-deserialization
    let b = NSKeyedUnarchiver.unarchiveObject(withFile: path)
    // ruleid: berite.swift.unsafe-deserialization
    let c = try NSKeyedUnarchiver.unarchiveTopLevelObjectWithData(data)
    let u = try NSKeyedUnarchiver(forReadingFrom: data)
    // ruleid: berite.swift.unsafe-deserialization
    u.requiresSecureCoding = false
    // ok: berite.swift.unsafe-deserialization
    let d = try NSKeyedUnarchiver.unarchivedObject(ofClass: NSString.self, from: data)
    // ok: berite.swift.unsafe-deserialization
    let e = try JSONDecoder().decode([String].self, from: data)
    // ok: berite.swift.unsafe-deserialization
    let s = u.decodeObject(of: NSString.self, forKey: "name")
    _ = (a, b, c, d, e, s)
}
