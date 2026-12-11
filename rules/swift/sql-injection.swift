import Fluent
import PostgresNIO
import SQLKit
import Vapor

func routes(_ app: Application) throws {
    app.get("users") { req async throws -> [Row] in
        let name: String = try req.query.get(String.self, at: "name")
        let sql = req.db as! any SQLDatabase
        let q = "SELECT * FROM users WHERE name = '\(name)'"
        // ruleid: berite.swift.sql-injection
        let rows = try await sql.raw(SQLQueryString(q)).all(decoding: Row.self)
        // ok: berite.swift.sql-injection
        _ = try await sql.raw("SELECT * FROM users WHERE name = \(bind: name)").all()
        // ok: berite.swift.sql-injection
        _ = try await sql.select().column("*").from("users").where("name", .equal, name).all()
        return rows
    }

    app.delete("posts", ":id") { req async throws -> HTTPStatus in
        let id = req.parameters.get("id")!
        let conn = try await req.application.postgres.connection()
        // ruleid: berite.swift.sql-injection
        _ = try await conn.simpleQuery("DELETE FROM posts WHERE id = " + id)
        let n = Int(id) ?? 0
        // ok: berite.swift.sql-injection
        _ = try await conn.simpleQuery("DELETE FROM posts WHERE id = \(n)")
        return .noContent
    }

    app.post("search") { req async throws -> String in
        let body = try req.content.decode(Search.self)
        let db = try Connection("app.sqlite3")
        // ruleid: berite.swift.sql-injection
        for row in try db.prepare("SELECT id FROM items WHERE title LIKE '%\(body.term)%'") { _ = row }
        // ok: berite.swift.sql-injection
        for row in try db.prepare("SELECT id FROM items WHERE title LIKE ?", "%\(body.term)%") { _ = row }
        return "ok"
    }
}
