import Foundation

enum Config {
    // ruleid: berite.swift.hardcoded-secret
    static let apiKey = "not-a-real-api-key-1"
    // ruleid: berite.swift.hardcoded-secret
    static let clientSecret: String = "not-a-real-client-secret"
    // ok: berite.swift.hardcoded-secret
    static let apiKeyHeader = "X-Api-Key"
    // ok: berite.swift.hardcoded-secret
    static let apiKey2 = ProcessInfo.processInfo.environment["API_KEY"] ?? ""
}

func connect() {
    // ruleid: berite.swift.hardcoded-secret
    let password = "not-a-real-password"
    // ok: berite.swift.hardcoded-secret
    let secret = "changeme"
    // ok: berite.swift.hardcoded-secret
    let password2 = ""
    // ok: berite.swift.hardcoded-secret
    let privateKey = "API_PRIVATE_KEY"
    // ruleid: berite.swift.hardcoded-secret
    let client = Client(host: "db.internal", password: "not-a-real-db-password")
    _ = (password, secret, password2, privateKey, client)
}
