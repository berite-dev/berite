get "/convert" do |env|
  # ruleid: berite.crystal.shell-interpolation
  out = `convert #{env.params.query["file"]} out.png`
  # ruleid: berite.crystal.shell-interpolation
  %x(tar xf #{env.params.body["archive"]})
  # ruleid: berite.crystal.shell-interpolation
  `ping -c 1 #{params[:host]}`
  # ok: berite.crystal.shell-interpolation
  `convert #{Process.quote(env.params.query["file"])} out.png`
end

def thumbnail(path : String, size : Int32)
  # ok: berite.crystal.shell-interpolation
  `convert #{path} -resize #{size} out.png`
end

def fixed
  # ok: berite.crystal.shell-interpolation
  `git rev-parse HEAD`
end

# ok: berite.crystal.shell-interpolation
# runs `make #{env.params.query["target"]}` for each target

def issue_text(env)
  <<-END_TEXT
  # ok: berite.crystal.shell-interpolation
  Route: `#{HTML.escape(env.request.resource)}`
  END_TEXT
end

get "/x" do |env|
  # ruleid: berite.crystal.shell-interpolation
  if `grep -c #{env.params.query["q"]} data.txt`.to_i > 0
  end
end
