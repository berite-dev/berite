import SwiftUI
import UIKit
import WebKit

class AppDelegate: UIResponder, UIApplicationDelegate {
    var webView: WKWebView!

    func application(_ app: UIApplication, open url: URL, options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {
        let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
        let target = comps?.queryItems?.first(where: { $0.name == "page" })?.value ?? ""
        // ruleid: berite.swift.webview-load-input
        webView.load(URLRequest(url: URL(string: target)!))
        // ruleid: berite.swift.webview-load-input
        webView.evaluateJavaScript("show('\(target)')")
        // ok: berite.swift.webview-load-input
        webView.load(URLRequest(url: URL(string: "https://app.example.com/help")!))
        return true
    }
}

class LinkHandler {
    let webView = WKWebView()
    let allowed: Set<String> = ["app.example.com"]

    func open(_ activity: NSUserActivity) {
        guard let link = activity.webpageURL else { return }
        if allowed.contains(link.host ?? "") {
            // ok: berite.swift.webview-load-input
            webView.load(URLRequest(url: link))
        }
    }

    func paste() {
        // ruleid: berite.swift.webview-load-input
        webView.loadHTMLString(UIPasteboard.general.string ?? "", baseURL: nil)
    }
}

struct Browser: View {
    let web = WKWebView()
    var body: some View {
        Text("x").onOpenURL { url in
            // ruleid: berite.swift.webview-load-input
            web.load(URLRequest(url: url))
        }
    }
}
