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
