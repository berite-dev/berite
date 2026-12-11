import os

from flask import Flask

app = Flask(__name__)
# ruleid: berite.python.flask-debug
app.config["DEBUG"] = True
# ok: berite.python.flask-debug
app.config["DEBUG"] = os.environ.get("FLASK_DEBUG") == "1"

if __name__ == "__main__":
    # ruleid: berite.python.flask-debug
    app.run(host="0.0.0.0", debug=True)
    # ok: berite.python.flask-debug
    app.run(host="127.0.0.1")
