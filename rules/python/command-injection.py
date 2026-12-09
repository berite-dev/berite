import asyncio
import os
import shlex
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    # ruleid: berite.python.command-injection
    os.system("ping -c 1 " + host)
    # ruleid: berite.python.command-injection
    out = subprocess.check_output(f"nslookup {host}", shell=True)
    # ruleid: berite.python.command-injection
    pipe = os.popen("whois %s" % host)
    # ruleid: berite.python.command-injection
    subprocess.run([request.form["tool"], "--version"])
    # ok: berite.python.command-injection
    subprocess.run(["ping", "-c", "1", host])
    # ok: berite.python.command-injection
    os.system("ping -c 1 " + shlex.quote(host))
    # ok: berite.python.command-injection
    subprocess.check_output("uptime", shell=True)
    return out + pipe.read()


@app.get("/convert/<name>")
async def convert(name):
    # ruleid: berite.python.command-injection
    proc = await asyncio.create_subprocess_shell("convert " + name + " out.png")
    # ok: berite.python.command-injection
    proc2 = await asyncio.create_subprocess_exec("convert", name, "out.png")
    return str(proc) + str(proc2)


def django_view(request):
    cmd = request.POST["cmd"]
    # ruleid: berite.python.command-injection
    status = subprocess.getstatusoutput(cmd)
    # ruleid: berite.python.command-injection
    os.execvp(cmd, [cmd])
    return status


def offline(cmd):
    # ok: berite.python.command-injection
    os.system(cmd)
