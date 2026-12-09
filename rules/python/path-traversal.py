import os
import shutil
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from flask import Flask, request, send_file, send_from_directory
from werkzeug.utils import secure_filename

app = Flask(__name__)
api = FastAPI()
BASE = "/srv/files"


@app.route("/download")
def download():
    name = request.args.get("file")
    # ruleid: berite.python.path-traversal
    with open(os.path.join(BASE, name)) as f:
        data = f.read()
    # ruleid: berite.python.path-traversal
    resp = send_file(BASE + "/" + name)
    # ok: berite.python.path-traversal
    resp2 = send_from_directory(BASE, name)
    # ok: berite.python.path-traversal
    with open(os.path.join(BASE, secure_filename(name))) as g:
        data += g.read()
    # ok: berite.python.path-traversal
    with open(os.path.join(BASE, os.path.basename(name))) as h:
        data += h.read()
    return data, resp, resp2


@app.post("/upload/<folder>")
def upload(folder):
    upload = request.files["doc"]
    # ruleid: berite.python.path-traversal
    os.makedirs(os.path.join(BASE, folder))
    # ruleid: berite.python.path-traversal
    Path(BASE, folder, upload.filename).write_bytes(upload.read())
    return "ok"


@api.get("/files/{name}")
async def files(name: str):
    # ruleid: berite.python.path-traversal
    return FileResponse(f"{BASE}/{name}")


def django_view(request):
    target = request.POST["path"]
    # ruleid: berite.python.path-traversal
    shutil.rmtree(target)
    # ruleid: berite.python.path-traversal
    os.remove(os.path.join(BASE, target))
    # ok: berite.python.path-traversal
    os.remove(os.path.join(BASE, "cache.tmp"))
    # ok: berite.python.path-traversal
    label = target.replace("/", "-")
    return label


def offline(name):
    # ok: berite.python.path-traversal
    return open(name).read()
