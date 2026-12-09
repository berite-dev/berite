import os

import jwt
import psycopg2
from flask import Flask

app = Flask(__name__)

# ruleid: berite.python.hardcoded-secret
SECRET_KEY = "k3v9-q8w2-zz71-m4n5-p0o9-x1c2"
# ruleid: berite.python.hardcoded-secret
app.secret_key = "b7f1c0e9a2d84f6e"
# ruleid: berite.python.hardcoded-secret
app.config["JWT_SECRET_KEY"] = "qw98-er76-ty54-ui32"
# ruleid: berite.python.hardcoded-secret
DB_PASSWORD = "Wint3r-is-c0ming"
# ok: berite.python.hardcoded-secret
API_KEY = os.environ["API_KEY"]
# ok: berite.python.hardcoded-secret
ADMIN_PASSWORD = "changeme"
# ok: berite.python.hardcoded-secret
password_field = "password"
# ok: berite.python.hardcoded-secret
app.config["SESSION_COOKIE_NAME"] = "app_session_cookie"


def connect():
    # ruleid: berite.python.hardcoded-secret
    return psycopg2.connect(host="db", user="app", password="Sp3cial-R0ast")


def token(user_id):
    # ruleid: berite.python.hardcoded-secret
    return jwt.encode({"sub": user_id}, "a9s8d7f6g5h4j3k2", algorithm="HS256")


def token2(user_id):
    # ok: berite.python.hardcoded-secret
    return jwt.encode({"sub": user_id}, os.environ["JWT_KEY"], algorithm="HS256")
