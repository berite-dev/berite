-- Test cases for berite.lua.open-redirect (opengrep --test). AGPL-3.0, see LICENSE.
local function login_done()
  local next_url = ngx.var.arg_next
  -- ruleid: berite.lua.open-redirect
  return ngx.redirect(next_url)
end

local function back()
  local headers = ngx.req.get_headers()
  -- ruleid: berite.lua.open-redirect
  ngx.header["Location"] = headers["referer"]
  ngx.exit(302)
end

local function home()
  -- ok: berite.lua.open-redirect
  return ngx.redirect("/dashboard")
end

local function by_id()
  local targets = { docs = "/docs", app = "/app" }
  -- ok: berite.lua.open-redirect
  return ngx.redirect(targets.docs)
end

return { login_done = login_done, back = back, home = home, by_id = by_id }
