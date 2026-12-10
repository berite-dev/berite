-- Test cases for berite.lua.code-injection (opengrep --test). AGPL-3.0, see LICENSE.
local cjson = require "cjson.safe"

local function calc()
  local expr = ngx.var.arg_expr
  -- ruleid: berite.lua.code-injection
  local fn = loadstring("return " .. expr)
  -- ruleid: berite.lua.code-injection
  local fn2 = load(ngx.req.get_body_data())
  -- ok: berite.lua.code-injection
  local data = cjson.decode(ngx.req.get_body_data())
  -- ok: berite.lua.code-injection
  local fn3 = load("return 1 + 1")
  ngx.say(fn(), fn2(), data, fn3())
end

local function plugin()
  local name = ngx.req.get_uri_args()["plugin"]
  -- ruleid: berite.lua.code-injection
  dofile("/srv/plugins/" .. name .. ".lua")
end

local function boot(conf)
  -- ok: berite.lua.code-injection
  local chunk = loadfile(conf.path)
  return chunk
end

return { calc = calc, plugin = plugin, boot = boot }
