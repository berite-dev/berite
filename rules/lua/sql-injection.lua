-- Test cases for berite.lua.sql-injection (opengrep --test). AGPL-3.0, see LICENSE.
local mysql = require "resty.mysql"
local pgmoon = require "pgmoon"

local function user()
  local db = mysql:new()
  local id = ngx.var.arg_id
  -- ruleid: berite.lua.sql-injection
  local res = db:query("SELECT * FROM users WHERE id = " .. id)
  -- ok: berite.lua.sql-injection
  local res2 = db:query("SELECT * FROM users WHERE id = " .. ngx.quote_sql_str(id))
  -- ok: berite.lua.sql-injection
  local res3 = db:query("SELECT * FROM users WHERE id = " .. tonumber(id))
  ngx.say(#res, #res2, #res3)
end

local function search()
  local pg = pgmoon.new({ database = "shop" })
  local args = ngx.req.get_uri_args()
  -- ruleid: berite.lua.sql-injection
  local q = "SELECT * FROM items WHERE name LIKE '%" .. args.q .. "%'"
  -- ruleid: berite.lua.sql-injection
  local rows = pg:query(q)
  -- ruleid: berite.lua.sql-injection
  local q2 = string.format("SELECT * FROM items WHERE owner = '%s'", args.owner)
  -- ok: berite.lua.sql-injection
  local q3 = string.format("SELECT * FROM items WHERE owner = %s", pg:escape_literal(args.owner))
  -- ok: berite.lua.sql-injection
  local rows2 = pg:query("SELECT * FROM items WHERE name = " .. pg:escape_literal(args.q))
  ngx.say(#rows, #rows2)
end

local function via_upstream()
  -- ruleid: berite.lua.sql-injection
  local sql = "DELETE FROM sessions WHERE token = '" .. ngx.var.cookie_session .. "'"
  local r = ngx.location.capture("/pg", { args = { sql = sql } })
  ngx.say(r.status)
end

local function report(month)
  local db = mysql:new()
  -- ok: berite.lua.sql-injection
  return db:query("SELECT * FROM sales WHERE month = '" .. month .. "'")
end

return { user = user, search = search, via_upstream = via_upstream, report = report }
