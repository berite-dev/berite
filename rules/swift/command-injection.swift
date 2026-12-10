import Foundation
import Vapor

func routes(_ app: Application) throws {
    app.post("convert") { req async throws -> String in
        let file = try req.content.get(String.self, at: "file")
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        // ruleid: berite.swift.command-injection
        p.arguments = ["-c", "convert " + file + " out.png"]
        try p.run()

        let tool = req.query[String.self, at: "tool"] ?? "ls"
        let q = Process()
        // ruleid: berite.swift.command-injection
        q.executableURL = URL(fileURLWithPath: "/usr/bin/" + tool)
        // ok: berite.swift.command-injection
        q.arguments = ["--input", file]
        try q.run()

        let s = Process()
        // ok: berite.swift.command-injection
        s.executableURL = URL(fileURLWithPath: "/usr/bin/convert")
        // ok: berite.swift.command-injection
        s.arguments = [file, "out.png"]
        try s.run()
        return "ok"
    }
}
