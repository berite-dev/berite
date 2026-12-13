import ast


def calc(expr, code):
    # ruleid: berite.python.eval-dynamic
    total = eval(expr)
    # ruleid: berite.python.eval-dynamic
    exec("result = " + code)
    # ok: berite.python.eval-dynamic
    value = ast.literal_eval(expr)
    # ok: berite.python.eval-dynamic
    exec("import json")
    # ok: berite.python.eval-dynamic
    fixed = eval("2 ** 10")
    return total, value, fixed


# request data is code-injection's finding; a value from elsewhere in the same view is still this rule's
@app.route("/calc")
def calc_view():
    stored = load_formula()
    # ok: berite.python.eval-dynamic
    eval(request.args["expr"])
    # ruleid: berite.python.eval-dynamic
    eval(stored)
