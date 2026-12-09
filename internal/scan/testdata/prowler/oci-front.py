# Stand-in between Prowler and floci-oci for TestOCIScanDeniedE2E (stdlib only, runs in the Prowler image's Python).
# TLS :4599 forwards every call to https://floci-oci:4599, except a GET whose path + query matches the pattern set by
# GET :8080/?deny=<regex>: that one gets the 404 NotAuthorizedOrNotFound real OCI gives a call the policy doesn't allow.
import http.server, re, ssl, threading, urllib.error, urllib.parse, urllib.request

deny = {"re": ""}
floci = ssl.create_default_context(cafile="/w/floci-ca.pem")


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, code, body, ctype="application/json", headers=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def any(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.server.server_address[1] == 8080:
            deny["re"] = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("deny", [""])[0]
            return self.reply(200, b"{}")
        if self.command == "GET" and deny["re"] and re.search(deny["re"], self.path):
            return self.reply(404, b'{"code": "NotAuthorizedOrNotFound", "message": "Authorization failed or requested resource not found"}')
        req = urllib.request.Request("https://floci-oci:4599" + self.path, data=body or None, method=self.command)
        for k, v in self.headers.items():
            if k.lower() not in ("host", "content-length", "connection", "accept-encoding"):
                req.add_header(k, v)
        try:
            r = urllib.request.urlopen(req, context=floci, timeout=60)
        except urllib.error.HTTPError as e:
            r = e
        self.reply(r.status, r.read(), r.headers.get("Content-Type", "application/json"),
                   [(k, v) for k, v in r.headers.items() if k.lower().startswith("opc-")])

    do_GET = do_POST = do_PUT = do_DELETE = any


for port, tls in ((8080, False), (4599, True)):
    s = http.server.ThreadingHTTPServer(("", port), H)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("/w/cert.pem", "/w/key.pem")
        s.socket = ctx.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
threading.Event().wait()
