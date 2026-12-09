-- Test cases for berite.lua.insecure-random (opengrep --test). AGPL-3.0, see LICENSE.
local _M = {}

function _M.new_session()
  -- ruleid: berite.lua.insecure-random
  local session_id = tostring(math.random(100000000, 999999999))
  return session_id
end

local function make_token(n)
  local out = {}
  for i = 1, n do
    -- ruleid: berite.lua.insecure-random
    out[i] = string.char(math.random(97, 122))
  end
  return table.concat(out)
end

function _M.reset(user)
  -- ruleid: berite.lua.insecure-random
  user.reset_code = math.random(1000, 9999)
  -- ruleid: berite.lua.insecure-random
  return { csrf = math.random(), name = user.name }
end

function _M.pick(servers)
  -- ok: berite.lua.insecure-random
  local idx = math.random(1, #servers)
  return servers[idx]
end

function _M.jitter()
  -- ok: berite.lua.insecure-random
  local delay = math.random() * 0.1
  return delay
end

_M.make_token = make_token
return _M
