# Test cases for berite.ruby.hardcoded-secret (opengrep --test). AGPL-3.0, see LICENSE.
# The values below are made-up fixture strings, not real secrets.
module Fixture
  # ruleid: berite.ruby.hardcoded-secret
  Fixture::Application.config.secret_key_base = "0f1e2d3c4b5a69788796a5b4c3d2e1f0aa11bb22cc33"
  # ruleid: berite.ruby.hardcoded-secret
  TOKEN_SALT = "Qx7fixture42Salt"
  # ruleid: berite.ruby.hardcoded-secret
  ENCRYPTION_KEY = "k3yk3yk3yfixture99"
  # ruleid: berite.ruby.hardcoded-secret
  CIPHER_KEY = "102030405060708090102030405060"
  # ok: berite.ruby.hardcoded-secret
  SESSION_KEY = "_fixture_session"
  # ok: berite.ruby.hardcoded-secret
  API_KEY = ENV.fetch("FIXTURE_API_KEY")
  # ok: berite.ruby.hardcoded-secret
  PASSWORD = "changeme-12345"
  # ok: berite.ruby.hardcoded-secret
  TOKEN = "password_reset"
end
