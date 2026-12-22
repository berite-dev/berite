"""Berite's Artemis driver: one run of some Artemis modules against one origin, in one sandbox, then exit.

Usage: run.py <module,module,...> <root URL> <requests per second>
       run.py --check    (compose's check at `up`: the binaries are there and the modules import)

Prints one JSON line per Artemis report on stdout; the last stderr line is the run's stats, and Berite fails the scan
unless it counts tasks and requests, and no crashed task, error, or over a tenth of requests the target did not answer.
Every HTTP request of Artemis and katana goes through a proxy on 127.0.0.1 that refuses any other origin (other hosts,
other ports of the same host); nothing here listens where the target could reach it.
"""

import collections
import datetime
import importlib
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# The only modules this image has the packages for (requirements.in).
MODULES = ["bruter", "vcs", "directory_index", "sql_injection_detector", "lfi_detector", "command_injection_detector"]
BINARIES = ["valkey-server", "initdb", "postgres", "pg_isready", "alembic", "karton-system", "katana", "uro", "stdbuf"]
PG = "/tmp/pg"
PROXY = "127.0.0.1:9009"
TAG = "berite"
LOGS = "/tmp/logs"


def log(**fields):
    print(json.dumps(fields, default=str), file=sys.stderr, flush=True)


class OriginProxy(BaseHTTPRequestHandler):
    """Forwards a request only to `origin` (scheme, host, port): CONNECT for https, absolute-form for http."""

    origin = None
    refused = forwarded = unreached = 0  # requests (https: tunnels) refused, sent on, and of those dropped

    def log_message(self, *args):
        pass

    def refuse(self):
        OriginProxy.refused += 1
        self.send_error(403, "off-target")  # http_requests.py turns this into a 403 answer (offtarget.py)

    def drop(self):
        """No answer at all, not an error page a module would read as the target's; the stats line counts it, and Berite
        fails the run when over a tenth of the requests are dropped."""
        OriginProxy.unreached += 1
        self.close_connection = True

    def do_CONNECT(self):
        host, _, port = self.path.rpartition(":")
        host = host.strip("[]").lower()
        if not port.isdigit() or self.origin != ("https", host, int(port)):
            return self.refuse()
        OriginProxy.forwarded += 1
        try:
            up = socket.create_connection((host, int(port)), timeout=30)
        except OSError:
            return self.drop()
        self.send_response(200, "Connection established")
        self.end_headers()
        tunnel(self.connection, up)
        self.close_connection = True

    def forward(self):
        u = urllib.parse.urlsplit(self.path)
        try:
            port = u.port or 80
        except ValueError:
            return self.refuse()
        if u.scheme != "http" or self.origin != ("http", (u.hostname or "").lower(), port):
            return self.refuse()
        OriginProxy.forwarded += 1
        try:
            up = socket.create_connection((u.hostname, port), timeout=30)
        except OSError:
            return self.drop()
        head = [f"{self.command} {urllib.parse.urlunsplit(('', '', u.path or '/', u.query, ''))} HTTP/1.1"]
        head += [f"{k}: {v}" for k, v in self.headers.items()
                 if k.lower() not in ("connection", "keep-alive", "proxy-connection", "proxy-authorization")]
        # One request per connection: the target closes after its response, which ends the relay below.
        head.append("Connection: close")
        up.sendall(("\r\n".join(head) + "\r\n\r\n").encode("latin-1"))
        # shortcut: Content-Length bodies only (Artemis posts forms); relay chunked bodies if a module ever sends one.
        n = int(self.headers.get("Content-Length") or 0)
        while n > 0:
            chunk = self.rfile.read(min(n, 1 << 16))
            if not chunk:
                break
            up.sendall(chunk)
            n -= len(chunk)
        self.close_connection = True
        with up:
            try:
                data = up.recv(1 << 16)
            except ConnectionResetError:
                return self.drop()
            except OSError:
                return
            if data[:5] == b"HTTP/" and data[9:12] in (b"502", b"503", b"504"):
                OriginProxy.unreached += 1  # the target's own proxy says it is down: passed on, and counted
            try:
                while data:
                    self.wfile.write(data)
                    data = up.recv(1 << 16)
            except OSError:  # a slow page (30 s) or the module closing its side ends this request only
                pass

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = forward


def tunnel(a, b):
    with b:
        while True:
            ready, _, _ = select.select([a, b], [], [], 120)
            if not ready:
                return
            for s in ready:
                data = s.recv(1 << 16)
                if not data:
                    return
                (b if s is a else a).sendall(data)


class BucketStub(BaseHTTPRequestHandler):
    """karton-system's one S3 call: HEAD on its bucket at start (garbage collection, the only other user, is off;
    Artemis' tasks carry no resources). Any other method gets the standard library's 501, so an unexpected S3 use
    fails loudly."""

    def log_message(self, *args):
        pass

    def do_HEAD(self):
        self.send_response(200 if self.path.rstrip("/") == "/karton" else 404)
        self.send_header("Content-Length", "0")
        self.end_headers()


def serve(addr, handler):
    host, port = addr.split(":")
    server = ThreadingHTTPServer((host, int(port)), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def start(name, argv, procs):
    out = open(os.path.join(LOGS, name + ".log"), "wb")
    procs[name] = subprocess.Popen(argv, stdout=out, stderr=subprocess.STDOUT)


def tail(name, n=1500):
    try:
        with open(os.path.join(LOGS, name + ".log"), "rb") as f:
            return f.read()[-n:].decode(errors="replace")
    except OSError:
        return ""


def check_alive(procs):
    for name, p in procs.items():
        if p.poll() is not None:
            raise RuntimeError(f"{name} exited {p.returncode}: {tail(name)}")


def step(argv):
    r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if r.returncode != 0:
        raise RuntimeError(f"{argv[0]} exited {r.returncode}: {r.stdout[-1500:].decode(errors='replace')}")


def wait_for(what, ok, procs, timeout=120):
    end = time.time() + timeout
    while not ok():
        check_alive(procs)
        if time.time() > end:
            raise RuntimeError(f"timed out waiting for {what}")
        time.sleep(0.5)


def report_lines(row, report, severity):
    """One output line per place a report names: an injection report lists its probe URLs in additional_data["result"]
    (the parameter is known when the probe has one, or it injected a header), any other report is its target URL."""
    base = {"module": row["receiver"], "type": str(report.report_type), "severity": severity}
    items = [i for i in (report.additional_data or {}).get("result", []) if isinstance(i, dict) and i.get("url")]
    if not items:
        return [{**base, "url": report.target, "reason": row["status_reason"] or ""}]
    lines = []
    for i in items:
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(i["url"]).query, keep_blank_values=True)
        headers = list(i.get("headers") or {})
        param = headers[0] if len(headers) == 1 else next(iter(query)) if len(query) == 1 and not headers else ""
        lines.append({**base, "url": i["url"], "param": param, "reason": i.get("statement") or row["status_reason"] or "",
                      "evidence": i.get("matched_indicator") or i.get("matched_error") or ""})
    return lines


def environment(rate):
    """Artemis reads its settings from the environment when its modules are imported."""
    os.environ.update({
        "POSTGRES_CONN_STR": f"postgresql://artemis@/postgres?host={PG}",
        "DB_CONN_STR": "unused",  # Artemis' config requires its old MongoDB setting; nothing connects to it
        "REDIS_CONN_STR": "redis://127.0.0.1:6379/1",
        "REQUESTS_PER_SECOND": str(rate),
        # one module at a time per target: the rate is the run's, not each module's
        "LOCK_SCANNED_TARGETS": "True",
        "SAVE_LOGS_IN_DATABASE": "False",
        "HTTP_PROXY": "http://" + PROXY, "HTTPS_PROXY": "http://" + PROXY,
        # host:port: only boto3 (Karton's S3 client) goes straight to the bucket stub; requests never matches a
        # host:port entry, so whatever it sends to loopback or *.localhost goes through the proxy too
        "NO_PROXY": "127.0.0.1:9000",
    })


def check():
    environment(1)
    missing = [b for b in BINARIES if not shutil.which(b)]
    if missing:
        sys.exit("missing: " + ", ".join(missing))
    for m in MODULES:
        importlib.import_module("artemis.modules." + m)
        importlib.import_module(f"artemis.reporting.modules.{m}.reporter")
    importlib.import_module("artemis.modules.classifier")
    print("artemis 4.0.0: " + ", ".join(MODULES))


def main():
    if sys.argv[1:] == ["--check"]:
        return check()
    modules, target, rate = [m for m in sys.argv[1].split(",") if m], sys.argv[2], float(sys.argv[3])
    if not modules or set(modules) - set(MODULES):
        sys.exit(f"modules: want some of {','.join(MODULES)}")
    u = urllib.parse.urlsplit(target)
    OriginProxy.origin = (u.scheme, u.hostname.lower(), u.port or {"http": 80, "https": 443}[u.scheme])
    root = f"{u.scheme}://{u.netloc}/"
    os.makedirs(LOGS, exist_ok=True)
    environment(rate)
    serve(PROXY, OriginProxy)
    serve("127.0.0.1:9000", BucketStub)

    procs = {}
    try:
        start("valkey", ["valkey-server", "--bind", "127.0.0.1", "--port", "6379", "--save", ""], procs)
        step(["initdb", "-D", PG + "/data", "-U", "artemis", "--auth=trust", "-E", "UTF8", "--locale=C"])
        start("postgres", ["postgres", "-D", PG + "/data", "-k", PG, "-c", "listen_addresses=", "-c", "max_connections=200"],
              procs)
        wait_for("PostgreSQL", lambda: subprocess.run(["pg_isready", "-q", "-h", PG]).returncode == 0, procs)
        step(["alembic", "upgrade", "head"])

        from karton.core.backend import KartonBackend
        from karton.core.config import Config as KartonConfig
        from karton.core.task import TaskState

        start("karton-system", ["karton-system", "--disable-gc"], procs)
        for m in ["classifier"] + modules:
            start(m, [sys.executable, "-m", "artemis.modules." + m], procs)
        backend = KartonBackend(KartonConfig())
        want = {"classifier", *modules}
        # Karton routes a task only to the modules bound when it arrives.
        wait_for("module binds", lambda: want <= {b.identity for b in backend.get_binds()}, procs)

        from artemis.producer import create_tasks

        (uid,) = create_tasks([root], tag=TAG)
        analysis = uid[1:uid.index("}")] if uid.startswith("{") else uid  # Karton 5: "{root_uid}:task_uid"

        while True:
            check_alive(procs)
            states = collections.Counter(t.status for t in backend.iter_all_tasks() if t.root_uid == analysis)
            if states[TaskState.DECLARED] + states[TaskState.SPAWNED] + states[TaskState.STARTED] == 0:
                break
            time.sleep(2)

        from artemis.db import DB
        from artemis.reporting.base.language import Language
        from artemis.reporting.base.reporter import Reporter
        from artemis.reporting.severity import get_severity

        for m in modules:
            importlib.import_module(f"artemis.reporting.modules.{m}.reporter")
        reporters = Reporter.__subclasses__()  # each reporter module defines one
        errors = reports = 0
        for row in DB().get_task_results_since(datetime.datetime(1970, 1, 1), tag=TAG):
            if row["status"] == "ERROR":
                errors += 1
                log(error={"module": row["receiver"], "reason": (row["status_reason"] or "")[:300]})
            if row["status"] != "INTERESTING":
                continue
            data = dict(row["task"])  # as Artemis' export hands results to its reporters
            data.update(row)
            for rep in reporters:
                for r in rep.create_reports(data, Language.en_US):
                    reports += 1
                    try:
                        severity = get_severity(r).value
                    except KeyError:  # a report type missing from Artemis' severity map: Berite makes it info
                        severity = ""
                    for line in report_lines(row, r, severity):
                        print(json.dumps(line, default=str), flush=True)
        log(tasks=sum(states.values()), crashed=states[TaskState.CRASHED], errors=errors, reports=reports,
            requests=OriginProxy.forwarded, refused=OriginProxy.refused, unreached=OriginProxy.unreached)
    except Exception as e:
        log(failed=str(e)[-2500:])
        sys.exit(1)
    finally:
        for p in procs.values():
            p.terminate()


if __name__ == "__main__":
    main()
