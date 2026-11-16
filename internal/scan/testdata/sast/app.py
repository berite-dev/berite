# Bandit fixture (D41): every issue below is on purpose.
import hashlib
import subprocess

password = "changeme"


def run(cmd):
    subprocess.call(cmd, shell=True)


def digest(b):
    return hashlib.md5(b).hexdigest()


def again(b):
    return hashlib.md5(b).hexdigest()


def check(x):
    assert x  # nosec
