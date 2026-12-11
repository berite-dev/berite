-- Test cases for berite.lua.tls-verify-disabled (opengrep --test). AGPL-3.0, see LICENSE.
local http = require "resty.http"
local https = require "ssl.https"

local function call(url)
  local httpc = http.new()
  -- ruleid: berite.lua.tls-verify-disabled
  local res = httpc:request_uri(url, { method = "GET", ssl_verify = false })
  -- ok: berite.lua.tls-verify-disabled
  local res2 = httpc:request_uri(url, { method = "GET", ssl_verify = true })
  return res, res2
end

local function raw(host)
  local sock = ngx.socket.tcp()
  sock:connect(host, 443)
  -- ruleid: berite.lua.tls-verify-disabled
  local sess = sock:sslhandshake(nil, host, false)
  -- ok: berite.lua.tls-verify-disabled
  local sess2 = sock:sslhandshake(nil, host, true)
  return sess, sess2
end

local function legacy(url)
  -- ruleid: berite.lua.tls-verify-disabled
  return https.request({ url = url, verify = "none" })
end

local function configured(url, opts)
  -- ruleid: berite.lua.tls-verify-disabled
  opts.ssl_verify = false
  if opts.tls_verify == false then
    -- ok: berite.lua.tls-verify-disabled
    opts.ssl_verify = false
  end
  -- ok: berite.lua.tls-verify-disabled
  return https.request({ url = url, verify = "peer" })
end

return { call = call, raw = raw, legacy = legacy, configured = configured }
