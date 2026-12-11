import Vapor

func routes(_ app: Application) throws {
    app.post("login") { req async throws -> Response in
        let next: String = req.query["next"] ?? "/"
        // ruleid: berite.swift.open-redirect
        return req.redirect(to: next)
    }

    app.get("out") { req -> Response in
        let target = req.parameters.get("url")!
        let res = Response(status: .seeOther)
        // ruleid: berite.swift.open-redirect
        res.headers.replaceOrAdd(name: .location, value: target)
        return res
    }

    app.get("home") { req -> Response in
        // ok: berite.swift.open-redirect
        return req.redirect(to: "/dashboard")
    }
}
