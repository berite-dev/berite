import Foundation
import SwiftUI

enum Keys {
    static let authToken = "authToken"
}

func signIn(password: String, token: String, apiKey: String) {
    let defaults = UserDefaults.standard
    // ruleid: berite.swift.userdefaults-secret
    defaults.set(password, forKey: "password")
    // ruleid: berite.swift.userdefaults-secret
    UserDefaults.standard.set(token, forKey: Keys.authToken)
    // ruleid: berite.swift.userdefaults-secret
    UserDefaults(suiteName: "group.app")?.setValue(apiKey, forKey: "api_key")
    // ok: berite.swift.userdefaults-secret
    defaults.set(true, forKey: "hasToken")
    // ok: berite.swift.userdefaults-secret
    defaults.set(Date(), forKey: "tokenExpiry")
    // ok: berite.swift.userdefaults-secret
    defaults.set("dark", forKey: "theme")
}

struct Settings: View {
    // ruleid: berite.swift.userdefaults-secret
    @AppStorage("sessionToken") var sessionToken: String = ""
    // ok: berite.swift.userdefaults-secret
    @AppStorage("username") var username: String = ""
    var body: some View { Text(username) }
}
