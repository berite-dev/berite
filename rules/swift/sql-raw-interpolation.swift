import SQLKit

func report(_ sql: any SQLDatabase, table: String, column: String, id: Int) async throws {
    // ruleid: berite.swift.sql-raw-interpolation
    _ = try await sql.raw("SELECT * FROM \(unsafeRaw: table) WHERE id = \(bind: id)").all()
    // ruleid: berite.swift.sql-raw-interpolation
    _ = try await sql.raw("SELECT \(raw: column) FROM items").all()
    // ok: berite.swift.sql-raw-interpolation
    _ = try await sql.raw("SELECT * FROM \(ident: table) WHERE id = \(bind: id)").all()
    // ok: berite.swift.sql-raw-interpolation
    _ = try await sql.raw("SELECT * FROM items ORDER BY id \(unsafeRaw: "DESC")").all()
}
