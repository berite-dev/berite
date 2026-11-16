# Test cases for berite.ruby.weak-cipher (opengrep --test). AGPL-3.0, see LICENSE.
class Vault
  def seal(data, key)
    # ruleid: berite.ruby.weak-cipher
    c = OpenSSL::Cipher.new("des-ede3-cbc")
    # ruleid: berite.ruby.weak-cipher
    e = OpenSSL::Cipher.new("aes-128-ecb")
    # ruleid: berite.ruby.weak-cipher
    a = OpenSSL::Cipher::AES.new(256, :ECB)
    # ok: berite.ruby.weak-cipher
    g = OpenSSL::Cipher.new("aes-256-gcm")
    # ok: berite.ruby.weak-cipher
    b = OpenSSL::Cipher::AES.new(256, :GCM)
    [c, e, a, g, b, data, key]
  end
end
