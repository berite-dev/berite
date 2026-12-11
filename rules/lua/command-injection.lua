-- Test cases for berite.lua.command-injection (opengrep --test). AGPL-3.0, see LICENSE.
local shell = require "resty.shell"

local function ping()
  local host = ngx.var.arg_host
  -- ruleid: berite.lua.command-injection
  os.execute("ping -c 1 " .. host)
  -- ruleid: berite.lua.command-injection
  local f = io.popen("dig " .. ngx.req.get_uri_args().name)
  -- ok: berite.lua.command-injection
  os.execute("uptime")
  -- ok: berite.lua.command-injection
  os.execute("sleep " .. tonumber(ngx.var.arg_n))
  f:close()
end

local function convert()
  local args = ngx.req.get_post_args()
  -- ruleid: berite.lua.command-injection
  local ok, out = shell.run("convert " .. args.file .. " out.png")
  -- ok: berite.lua.command-injection
  local proc = ngx.pipe.spawn({"convert", args.file, "out.png"})
  -- ruleid: berite.lua.command-injection
  local proc2 = ngx.pipe.spawn("convert " .. args.file)
end

local function job(path)
  -- ok: berite.lua.command-injection
  os.execute("gzip " .. path)
end

return { ping = ping, convert = convert, job = job }
