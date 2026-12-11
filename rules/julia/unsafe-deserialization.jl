using HTTP, Serialization, JSON3

function import_handler(req::HTTP.Request)
    # ruleid: berite.julia.unsafe-deserialization
    model = deserialize(IOBuffer(req.body))
    buf = IOBuffer(HTTP.payload(req))
    # ruleid: berite.julia.unsafe-deserialization
    Serialization.deserialize(buf)
    # ok: berite.julia.unsafe-deserialization
    data = JSON3.read(req.body)
    return HTTP.Response(200)
end

function load_cache(path)
    # ok: berite.julia.unsafe-deserialization
    open(deserialize, path)
end
