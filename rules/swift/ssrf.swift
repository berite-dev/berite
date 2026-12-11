import AsyncHTTPClient
import Vapor

func routes(_ app: Application) throws {
    app.get("preview") { req async throws -> ClientResponse in
        let url: String = try req.query.get(at: "url")
        // ruleid: berite.swift.ssrf
        return try await req.client.get(URI(string: url))
    }

    app.post("hook") { req async throws -> HTTPStatus in
        let body = try req.content.decode(Hook.self)
        // ruleid: berite.swift.ssrf
        let request = HTTPClientRequest(url: body.callback)
        _ = try await HTTPClient.shared.execute(request, timeout: .seconds(5))
        // ruleid: berite.swift.ssrf
        _ = try await URLSession.shared.data(from: URL(string: body.callback)!)
        // ok: berite.swift.ssrf
        _ = try await req.client.get("https://api.example.com/v1/status")
        let id = req.parameters.get("id", as: Int.self) ?? 0
        // ok: berite.swift.ssrf
        _ = try await req.client.get(URI(string: "https://api.example.com/items/\(id)"))
        return .ok
    }
}
