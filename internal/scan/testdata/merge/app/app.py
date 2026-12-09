# Merge fixture for Bandit and the test Opengrep rules: every issue below is on purpose; never run.
import hashlib
import subprocess
import yaml


def run(arg):
    cmd = "ls " + arg
    subprocess.call(cmd, shell=True)


def digest(b):
    return hashlib.md5(b).hexdigest()


def load(b):
    return yaml.load(b)


def check(x):
    assert x
