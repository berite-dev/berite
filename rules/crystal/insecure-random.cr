CHARS = ("a".."z").to_a + ("0".."9").to_a

def new_session(user)
  # ruleid: berite.crystal.insecure-random
  user.session_token = Random.new.hex(16)
  # ruleid: berite.crystal.insecure-random
  reset_code = rand(100_000..999_999).to_s
  # ruleid: berite.crystal.insecure-random
  api_key = (1..32).map { CHARS.sample }.join
  # ok: berite.crystal.insecure-random
  user.session_token = Random::Secure.hex(16)
  # ok: berite.crystal.insecure-random
  delay = rand(500)
  # ok: berite.crystal.insecure-random
  server = SERVERS.sample
  # ok: berite.crystal.insecure-random
  @id = Random.new.hex(8)
end
