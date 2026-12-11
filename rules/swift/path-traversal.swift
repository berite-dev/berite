import Foundation
import Vapor

func routes(_ app: Application) throws {
    let base = app.directory.publicDirectory + "uploads/"

    app.get("files", ":name") { req async throws -> Response in
        let name = req.parameters.get("name")!
        // ruleid: berite.swift.path-traversal
        return try await req.fileio.asyncStreamFile(at: base + name)
    }

    app.get("download") { req -> Response in
        let name: String = try req.query.get(at: "f")
        // ruleid: berite.swift.path-traversal
        return req.fileio.streamFile(at: base + name)
    }

    app.delete("files") { req -> HTTPStatus in
        let name: String = try req.query.get(at: "f")
        // ruleid: berite.swift.path-traversal
        try FileManager.default.removeItem(atPath: base + name)
        let safe = URL(fileURLWithPath: name).lastPathComponent
        // ok: berite.swift.path-traversal
        try FileManager.default.removeItem(atPath: base + safe)
        // ok: berite.swift.path-traversal
        _ = FileManager.default.contents(atPath: base + "index.html")
        return .noContent
    }
}
