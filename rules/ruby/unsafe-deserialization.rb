# Test cases for berite.ruby.unsafe-deserialization (opengrep --test). AGPL-3.0, see LICENSE.
class PrefsController < ApplicationController
  def restore
    # ruleid: berite.ruby.unsafe-deserialization
    prefs = Marshal.load(Base64.decode64(params[:blob]))
    # ruleid: berite.ruby.unsafe-deserialization
    config = YAML.unsafe_load(request.body.read)
    # ruleid: berite.ruby.unsafe-deserialization
    legacy = Oj.load(cookies[:state])
    # ok: berite.ruby.unsafe-deserialization
    data = JSON.parse(request.body.read)
    # ok: berite.ruby.unsafe-deserialization
    safe = YAML.safe_load(params[:yaml])
    # ok: berite.ruby.unsafe-deserialization
    strict = Oj.load(params[:json], mode: :strict)
    # ok: berite.ruby.unsafe-deserialization
    own = Marshal.load(File.binread("cache/prefs.bin"))
    render json: [prefs, config, legacy, data, safe, strict, own]
  end
end

class Sync < Roda
  route do |r|
    r.post "import" do
      # ruleid: berite.ruby.unsafe-deserialization
      Marshal.load(r.body.read)
    end
  end
end

# a block's or a lambda's own parameter named params is not the request's params
class LocalParams
  def run(items)
    # ok: berite.ruby.unsafe-deserialization
    items.each { |params| Marshal.load(Base64.decode64(params[:blob])) }
    # ok: berite.ruby.unsafe-deserialization
    handler = ->(params) { Marshal.load(Base64.decode64(params[:blob])) }
    # ruleid: berite.ruby.unsafe-deserialization
    other = ->(item) { Marshal.load(Base64.decode64(params[:blob])) }
  end
end
