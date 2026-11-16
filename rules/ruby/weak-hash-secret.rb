# Test cases for berite.ruby.weak-hash-secret (opengrep --test). AGPL-3.0, see LICENSE.
class Account
  SALT = "x"

  def check(password)
    # ruleid: berite.ruby.weak-hash-secret
    stored == Digest::MD5.hexdigest(password)
  end

  def api_digest(id)
    # ruleid: berite.ruby.weak-hash-secret
    OpenSSL::Digest::SHA1.hexdigest("#{SALT}:#{id}:#{api_key}")
  end

  def etag(body)
    # ok: berite.ruby.weak-hash-secret
    Digest::MD5.hexdigest(body)
  end

  def store(password)
    # ok: berite.ruby.weak-hash-secret
    BCrypt::Password.create(password)
  end
end
