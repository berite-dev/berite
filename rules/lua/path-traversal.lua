-- Test cases for berite.lua.path-traversal (opengrep --test). AGPL-3.0, see LICENSE.
local root = "/srv/files/"

local function download()
  local name = ngx.var.arg_name
  -- ruleid: berite.lua.path-traversal
  local f = io.open(root .. name, "rb")
  -- ok: berite.lua.path-traversal
  local g = io.open(root .. "index.txt", "rb")
  -- ok: berite.lua.path-traversal
  local h = io.open(root .. ngx.md5(name), "rb")
  -- ok: berite.lua.path-traversal
  local c = io.open("/var/cache/" .. ngx.var.upstream_cache_key, "rb")
  ngx.print(f:read("*a"), g:read("*a"), h:read("*a"))
end

local function delete()
  local args = ngx.req.get_post_args()
  -- ruleid: berite.lua.path-traversal
  os.remove(root .. args.file)
  -- ruleid: berite.lua.path-traversal
  for line in io.lines(root .. args.log) do ngx.say(line) end
end

local function rotate(path)
  -- ok: berite.lua.path-traversal
  os.rename(path, path .. ".1")
end

return { download = download, delete = delete, rotate = rotate }
