using Genie, Genie.Requests

route("/calc", method = POST) do
    expr = postpayload(:expr)
    # ruleid: berite.julia.code-injection
    result = eval(Meta.parse(expr))
    ex = Meta.parse(params(:formula))
    # ruleid: berite.julia.code-injection
    Core.eval(Main, ex)
    # ruleid: berite.julia.code-injection
    include_string(Main, jsonpayload()["code"])
    # ok: berite.julia.code-injection
    n = parse(Int, expr)
    # ok: berite.julia.code-injection
    eval(:(1 + 2))
    string(result)
end

function load_plugin(path)
    # ok: berite.julia.code-injection
    include_string(Main, read(path, String))
end
