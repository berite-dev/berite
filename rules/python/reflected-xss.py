import html
import json

from django.http import HttpResponse
from django.utils.html import escape, format_html
from django.utils.safestring import mark_safe
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from flask import Flask, jsonify, make_response, render_template, request
from markupsafe import Markup

app = Flask(__name__)
api = FastAPI()


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    # ruleid: berite.python.reflected-xss
    return "<h1>Hello " + name + "</h1>"


@app.route("/greet")
def greet():
    # ruleid: berite.python.reflected-xss
    return f"<p>{request.args['msg']}</p>", 200


@app.route("/safe")
def safe():
    name = request.args.get("name", "")
    # ok: berite.python.reflected-xss
    return render_template("hello.html", msg=f"Hello {name}")


@app.route("/escaped")
def escaped():
    # ok: berite.python.reflected-xss
    return "<h1>Hello " + html.escape(request.args["name"]) + "</h1>"


@app.route("/api")
def api_view():
    # ok: berite.python.reflected-xss
    return jsonify(name=request.args.get("name"))


@app.route("/bio")
def bio():
    # ruleid: berite.python.reflected-xss
    banner = Markup("<b>" + request.form["bio"] + "</b>")
    # ruleid: berite.python.reflected-xss
    resp = make_response(request.args["text"])
    # ok: berite.python.reflected-xss
    page = make_response(render_template("bio.html", bio=request.form["bio"]))
    return render_template("bio.html", banner=banner), resp, page


def django_view(request):
    q = request.GET.get("q", "")
    # ruleid: berite.python.reflected-xss
    HttpResponse("<p>Results for " + q + "</p>")
    # ruleid: berite.python.reflected-xss
    mark_safe("<i>%s</i>" % q)
    # ok: berite.python.reflected-xss
    format_html("<p>Results for {}</p>", q)
    # ok: berite.python.reflected-xss
    HttpResponse("<p>Results for " + escape(q) + "</p>")
    # ok: berite.python.reflected-xss
    return HttpResponse(json.dumps({"q": q}), content_type="application/json")


@api.get("/page", response_class=HTMLResponse)
async def page(title: str):
    # ruleid: berite.python.reflected-xss
    return HTMLResponse("<title>" + title + "</title>")


@api.get("/plain")
async def plain(title: str):
    # ok: berite.python.reflected-xss
    return "Title: " + title
