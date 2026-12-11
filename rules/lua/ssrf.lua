-- Test cases for berite.lua.ssrf (opengrep --test). AGPL-3.0, see LICENSE.
local http = require "resty.http"

local function proxy()
  local target = ngx.var.arg_target
  -- ruleid: berite.lua.ssrf
  local res = ngx.location.capture("/internal/" .. target)
  -- ok: berite.lua.ssrf
  local res2 = ngx.location.capture("/search", { args = { q = target } })
  -- ok: berite.lua.ssrf
  local res3 = ngx.location.capture("/item/" .. ngx.escape_uri(target))
  ngx.say(res.body, res2.body, res3.body)
end

local function fetch()
  local httpc = http.new()
  local args = ngx.req.get_uri_args()
  -- ruleid: berite.lua.ssrf
  local res, err = httpc:request_uri(args.url, { method = "GET" })
  -- ruleid: berite.lua.ssrf
  local ok = httpc:connect(ngx.req.get_headers()["x-backend"], 80)
  -- ok: berite.lua.ssrf
  local res2 = httpc:request_uri("https://api.example.org/v1/items", { query = { id = args.id } })
  ngx.say(res.status, ok, res2.status)
end

local function jump()
  -- ruleid: berite.lua.ssrf
  return ngx.exec(ngx.var.arg_next)
end

local function health(url)
  local httpc = http.new()
  -- ok: berite.lua.ssrf
  return httpc:request_uri(url)
end

local backends = { users = "http://users.internal", orders = "http://orders.internal" }

local function status()
  local httpc = http.new()
  local backend = backends[ngx.var.arg_backend]
  -- ok: berite.lua.ssrf
  return httpc:request_uri(backend .. "/status")
end

return { proxy = proxy, fetch = fetch, jump = jump, health = health, status = status }
