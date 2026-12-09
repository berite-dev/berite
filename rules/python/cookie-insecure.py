from flask import Flask, make_response

app = Flask(__name__)
# ruleid: berite.python.cookie-insecure
SESSION_COOKIE_SECURE = False
# ruleid: berite.python.cookie-insecure
app.config["SESSION_COOKIE_HTTPONLY"] = False
# ok: berite.python.cookie-insecure
CSRF_COOKIE_SECURE = True
# ok: berite.python.cookie-insecure
USE_TZ = False


@app.route("/login")
def login():
    resp = make_response("ok")
    # ruleid: berite.python.cookie-insecure
    resp.set_cookie("session_id", "v", secure=False)
    # ruleid: berite.python.cookie-insecure
    resp.set_cookie("auth_token", "v", secure=True)
    # ok: berite.python.cookie-insecure
    resp.set_cookie("auth_token", "v", secure=True, httponly=True, samesite="Lax")
    # ok: berite.python.cookie-insecure
    resp.set_cookie("theme", "dark")
    # ok: berite.python.cookie-insecure
    resp.set_cookie("session_id", "", expires=0)
    return resp
