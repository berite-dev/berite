import re

import ldap
from flask import Flask, request
from ldap3 import Connection, Server
from ldap3.utils.conv import escape_filter_chars

app = Flask(__name__)
l = ldap.initialize("ldap://ldap.example.internal")
conn = Connection(Server("ldap.example.internal"))


@app.route("/user")
def user():
    uid = request.args.get("uid")
    # ruleid: berite.python.ldap-injection
    found = l.search_s("ou=people,dc=example", ldap.SCOPE_SUBTREE, "(uid=" + uid + ")")
    # ok: berite.python.ldap-injection
    found2 = l.search_s("ou=people,dc=example", ldap.SCOPE_SUBTREE,
                        "(uid=" + ldap.filter.escape_filter_chars(uid) + ")")
    # ruleid: berite.python.ldap-injection
    conn.search("dc=example", f"(&(objectClass=person)(cn={uid}))")
    # ok: berite.python.ldap-injection
    conn.search("dc=example", "(cn=%s)" % escape_filter_chars(uid))
    # ok: berite.python.ldap-injection
    m = re.search(uid, "some text")
    return str(found) + str(found2) + str(m)
