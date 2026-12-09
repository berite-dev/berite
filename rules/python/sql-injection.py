import sqlite3

import pandas as pd
from django.db import connection
from django.db.models.expressions import RawSQL
from fastapi import Depends, FastAPI
from flask import Flask, request
from sqlalchemy import text

app = Flask(__name__)
api = FastAPI()
db = sqlite3.connect("app.db")


@app.route("/user")
def user():
    name = request.args.get("name")
    cur = db.cursor()
    # ruleid: berite.python.sql-injection
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
    # ruleid: berite.python.sql-injection
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    # ruleid: berite.python.sql-injection
    cur.execute("SELECT * FROM users WHERE name = '%s'" % request.form["name"])
    # ok: berite.python.sql-injection
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    # ok: berite.python.sql-injection
    cur.execute("SELECT * FROM users WHERE id = %d" % int(request.args["id"]))
    return "ok"


@app.route("/report/<column>")
def report(column):
    # ruleid: berite.python.sql-injection
    stmt = text("SELECT %s FROM report" % column)
    # ok: berite.python.sql-injection
    stmt2 = text("SELECT total FROM report WHERE owner = :owner").bindparams(owner=column)
    # ruleid: berite.python.sql-injection
    frame = pd.read_sql("SELECT * FROM t ORDER BY " + column, db)
    return str(stmt) + str(stmt2) + str(frame)


def django_view(request, slug):
    # ruleid: berite.python.sql-injection
    rows = Person.objects.raw("SELECT * FROM person WHERE slug = '%s'" % slug)
    # ok: berite.python.sql-injection
    rows2 = Person.objects.raw("SELECT * FROM person WHERE slug = %s", [slug])
    # ruleid: berite.python.sql-injection
    people = Person.objects.extra(where=["name = '%s'" % request.GET["q"]])
    # ruleid: berite.python.sql-injection
    annotated = Person.objects.annotate(v=RawSQL("SELECT " + request.GET["col"], []))
    with connection.cursor() as c:
        # ruleid: berite.python.sql-injection
        c.execute("DELETE FROM person WHERE id = " + request.POST["id"])
        # ok: berite.python.sql-injection
        c.execute("DELETE FROM person WHERE id = %s", [request.POST["id"]])
    return rows, rows2, people, annotated


@api.get("/items/{item_id}")
async def item(item_id: str, q: str = None, session=Depends(get_session)):
    # ruleid: berite.python.sql-injection
    await session.execute(text(f"SELECT * FROM item WHERE id = '{item_id}'"))
    # ruleid: berite.python.sql-injection
    await session.execute(text("SELECT * FROM item WHERE name LIKE '%" + q + "%'"))
    # ok: berite.python.sql-injection
    await session.execute(text("SELECT * FROM item WHERE id = :id"), {"id": item_id})
    # ok: berite.python.sql-injection
    await session.execute(text("SELECT * FROM item WHERE owner = '" + session.user + "'"))


def offline(name):
    # ok: berite.python.sql-injection
    db.execute("SELECT * FROM users WHERE name = '" + name + "'")
