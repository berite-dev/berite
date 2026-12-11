require "digest/md5"
require "digest/sha1"
require "crypto/bcrypt/password"

class User
  def initialize(@password : String)
  end

  def store
    # ruleid: berite.crystal.weak-hash
    @hash = Digest::MD5.hexdigest(@password)
  end

  def hash_password(pw : String)
    # ruleid: berite.crystal.weak-hash
    Digest::SHA1.hexdigest(pw)
  end

  def store_safe
    # ok: berite.crystal.weak-hash
    @hash = Crypto::Bcrypt::Password.create(@password).to_s
  end

  def etag(body : String)
    # ok: berite.crystal.weak-hash
    Digest::MD5.hexdigest(body)
  end
end
