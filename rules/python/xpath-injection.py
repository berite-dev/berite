from flask import Flask, request
from lxml import etree

app = Flask(__name__)
tree = etree.parse("users.xml")


@app.route("/user")
def user():
    name = request.args.get("name")
    # ruleid: berite.python.xpath-injection
    hits = tree.xpath("//user[@name='" + name + "']")
    # ok: berite.python.xpath-injection
    hits2 = tree.xpath("//user[@name=$name]", name=name)
    # ruleid: berite.python.xpath-injection
    finder = etree.XPath(f"//user[@role='{request.args['role']}']")
    # ruleid: berite.python.xpath-injection
    node = tree.getroot().find(".//user[@id='" + name + "']")
    # ok: berite.python.xpath-injection
    pos = name.find("@")
    return str(hits) + str(hits2) + str(finder) + str(node) + str(pos)
