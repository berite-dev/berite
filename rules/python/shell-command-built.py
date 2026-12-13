import os
import shlex
import subprocess


def backup(path, host):
    # ruleid: berite.python.shell-command-built
    os.system("tar -czf /tmp/b.tgz " + path)
    # ruleid: berite.python.shell-command-built
    subprocess.call(f"scp /tmp/b.tgz {host}:", shell=True)
    # ruleid: berite.python.shell-command-built
    out = subprocess.getoutput("du -sh %s" % path)
    # ok: berite.python.shell-command-built
    os.system("sync")
    # ok: berite.python.shell-command-built
    subprocess.call("ls -la " + shlex.quote(path), shell=True)
    # ok: berite.python.shell-command-built
    subprocess.call(["scp", "/tmp/b.tgz", host + ":"])
    # ok: berite.python.shell-command-built
    subprocess.call(f"scp /tmp/b.tgz {host}:", shell=False)
    return out


# request data is command-injection's finding; a value from elsewhere in the same view is still this rule's
@app.route("/ping")
def ping():
    gateway = load_gateway()
    # ok: berite.python.shell-command-built
    os.system("ping -c 1 " + request.args["host"])
    # ruleid: berite.python.shell-command-built
    os.system("ping -c 1 " + gateway)
