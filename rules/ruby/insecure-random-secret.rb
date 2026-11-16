# Test cases for berite.ruby.insecure-random-secret (opengrep --test). AGPL-3.0, see LICENSE.
class Invite
  ALPHABET = ("a".."z").to_a

  def issue
    # ruleid: berite.ruby.insecure-random-secret
    @token = ALPHABET.sample(24).join
    # ruleid: berite.ruby.insecure-random-secret
    otp_code = rand(100_000..999_999)
    # ok: berite.ruby.insecure-random-secret
    @secure_token = SecureRandom.urlsafe_base64(32)
    # ok: berite.ruby.insecure-random-secret
    delay = rand(5)
    sleep(delay)
    otp_code
  end

  def generate_reset_code
    # ruleid: berite.ruby.insecure-random-secret
    Random.new.rand(10**6).to_s
  end

  def pick_color
    # ok: berite.ruby.insecure-random-secret
    %w[red green blue].sample
  end
end
