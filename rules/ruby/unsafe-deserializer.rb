# Test cases for berite.ruby.unsafe-deserializer (opengrep --test). AGPL-3.0, see LICENSE.
class SessionCache
  def read(blob, path)
    # ruleid: berite.ruby.unsafe-deserializer
    state = Marshal.load(Base64.decode64(blob))
    # ruleid: berite.ruby.unsafe-deserializer
    conf = YAML.unsafe_load(File.read(path))
    # ruleid: berite.ruby.unsafe-deserializer
    obj = Oj.load(blob, mode: :object)
    # ok: berite.ruby.unsafe-deserializer
    copy = Marshal.load(Marshal.dump(state))
    # ok: berite.ruby.unsafe-deserializer
    safe = YAML.safe_load(File.read(path), permitted_classes: [Date])
    # ok: berite.ruby.unsafe-deserializer
    data = JSON.parse(blob)
    [state, conf, obj, copy, safe, data]
  end
end

# request data is unsafe-deserialization's finding; a value from elsewhere in the same action is still this rule's
class PrefsController < ApplicationController
  def restore
    cached = Rails.cache.read("prefs")
    # ok: berite.ruby.unsafe-deserializer
    prefs = Marshal.load(Base64.decode64(params[:blob]))
    # ruleid: berite.ruby.unsafe-deserializer
    saved = Marshal.load(Base64.decode64(cached))
    render json: [prefs, saved]
  end
end
