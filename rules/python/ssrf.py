import urllib.request

import httpx
import requests
from fastapi import FastAPI
from flask import Flask, request

app = Flask(__name__)
api = FastAPI()


@app.route("/fetch")
def fetch():
    url = request.args.get("url")
    # ruleid: berite.python.ssrf
    r = requests.get(url, timeout=5)
    # ruleid: berite.python.ssrf
    page = urllib.request.urlopen(request.form["target"])
    # ruleid: berite.python.ssrf
    r2 = requests.post("http://" + request.args["host"] + "/hook", json={})
    # ok: berite.python.ssrf
    r3 = requests.get("https://api.example.com/users/" + request.args["id"])
    # ok: berite.python.ssrf
    r4 = requests.get(f"https://api.example.com/search?q={url}")
    # ok: berite.python.ssrf
    r5 = requests.get("https://api.example.com/status")
    return r.text + page.read().decode() + r2.text + r3.text + r4.text + r5.text


@api.get("/proxy")
async def proxy(target: str):
    async with httpx.AsyncClient() as client:
        # ruleid: berite.python.ssrf
        resp = await client.get(target)
    # ruleid: berite.python.ssrf
    r = httpx.get(target)
    return resp.text + r.text


def django_view(request):
    s = requests.Session()
    # ruleid: berite.python.ssrf
    s.get(request.GET["callback"])
    cache = {}
    # ok: berite.python.ssrf
    cache.get(request.GET["callback"])


def offline(url):
    # ok: berite.python.ssrf
    return requests.get(url)
