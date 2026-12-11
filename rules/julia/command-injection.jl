using HTTP

function convert_handler(req::HTTP.Request)
    q = HTTP.queryparams(HTTP.URI(req.target))
    file = q["file"]
    # ruleid: berite.julia.command-injection
    run(`sh -c "convert $file out.png"`)
    line = "tar xf " * file
    # ruleid: berite.julia.command-injection
    run(`bash -c $line`)
    # ruleid: berite.julia.command-injection
    read(`$file --version`, String)
    # ruleid: berite.julia.command-injection
    run(Cmd(["sh", "-c", line]))
    # ok: berite.julia.command-injection
    run(`convert $file out.png`)
    # ok: berite.julia.command-injection
    run(Cmd(["convert", file, "out.png"]))
    # ok: berite.julia.command-injection
    run(`sh -c "convert in.png out.png"`)
    return HTTP.Response(200)
end

function local_tool(settings)
    # ok: berite.julia.command-injection
    run(`sh -c $(settings.command)`)
end
