require "kemal"

get "/convert" do |env|
  file = env.params.query["file"]
  fmt = env.params.body["format"]?
  # ruleid: berite.crystal.command-injection
  system("convert #{file} out.png")
  # ruleid: berite.crystal.command-injection
  Process.run("convert #{file} out.#{fmt}", shell: true)
  # ruleid: berite.crystal.command-injection
  Process.new(command: "tar xf #{file}", shell: true)
  # ruleid: berite.crystal.command-injection
  Process.run(env.request.headers["X-Tool"], args: ["--version"])
  # ok: berite.crystal.command-injection
  Process.run("convert", args: [file, "out.png"])
  # ok: berite.crystal.command-injection
  system("convert in.png out.png")
  size = env.params.query["size"].to_i
  # ok: berite.crystal.command-injection
  system("convert -resize #{size} in.png out.png")
end

post "/run/:tool" do |env|
  tool = env.params.url["tool"]
  # ruleid: berite.crystal.command-injection
  output = Process.run(tool, shell: true, output: Process::Redirect::Pipe)
end

def local_tool(settings)
  # ok: berite.crystal.command-injection
  system(settings.command)
end
