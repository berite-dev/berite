# Test cases for berite.ruby.jwt-verify-disabled (opengrep --test). AGPL-3.0, see LICENSE.
class ApiAuth
  def claims(header)
    token = header.to_s.delete_prefix("Bearer ")
    # ruleid: berite.ruby.jwt-verify-disabled
    payload, = JWT.decode(token, nil, false)
    # ruleid: berite.ruby.jwt-verify-disabled
    JWT.decode(token, signing_key, true, algorithms: ["HS256", "none"])
    # ok: berite.ruby.jwt-verify-disabled
    JWT.decode(token, signing_key, true, algorithm: "HS256")
    payload
  end
end
