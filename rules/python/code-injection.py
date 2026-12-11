import ast
import importlib
import json

from fastapi import FastAPI
from flask import Flask, request

app = Flask(__name__)
api = FastAPI()


@app.route("/calc")
def calc():
    expr = request.args.get("expr")
    # ruleid: berite.python.code-injection
    result = eval(expr)
    # ruleid: berite.python.code-injection
    exec("x = " + request.form["x"])
    # ok: berite.python.code-injection
    value = ast.literal_eval(expr)
    # ok: berite.python.code-injection
    data = json.loads(request.data)
    # ok: berite.python.code-injection
    total = eval("1 + 2")
    return str(result) + str(value) + str(data) + str(total)


@api.post("/plugin/{name}")
async def plugin(name: str):
    # ruleid: berite.python.code-injection
    mod = importlib.import_module(name)
    return mod.__name__


def django_view(request):
    # ruleid: berite.python.code-injection
    code = compile(request.body, "<req>", "exec")
    return code


def offline(expr):
    # ok: berite.python.code-injection
    return eval(expr)
