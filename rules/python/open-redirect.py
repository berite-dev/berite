from django.http import HttpResponseRedirect
from django.shortcuts import redirect as dj_redirect
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from flask import Flask, redirect, request, url_for

app = Flask(__name__)
api = FastAPI()


@app.route("/login")
def login():
    nxt = request.args.get("next")
    # ruleid: berite.python.open-redirect
    return redirect(nxt or "/")


@app.route("/logout")
def logout():
    # ok: berite.python.open-redirect
    return redirect(url_for("index", lang=request.args.get("lang")))


@api.get("/go")
async def go(to: str):
    # ruleid: berite.python.open-redirect
    return RedirectResponse(url=to)


def django_view(request):
    # ruleid: berite.python.open-redirect
    return HttpResponseRedirect(request.GET["next"])


def django_safe(request):
    target = request.GET.get("next")
    if url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}):
        # ok: berite.python.open-redirect
        return dj_redirect(reverse("home"))
    # ok: berite.python.open-redirect
    return dj_redirect(reverse("search") + "?q=%s" % request.GET["q"])


def slash_fix(request, path):
    # ok: berite.python.open-redirect
    return HttpResponseRedirect(path + "/")
