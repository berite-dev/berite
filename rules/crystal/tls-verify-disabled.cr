require "http/client"
require "openssl"

def fetch(url)
  ctx = OpenSSL::SSL::Context::Client.new
  # ruleid: berite.crystal.tls-verify-disabled
  ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE
  HTTP::Client.get(url, tls: ctx)
end

def fetch2(url)
  # ruleid: berite.crystal.tls-verify-disabled
  HTTP::Client.get(url, tls: OpenSSL::SSL::Context::Client.insecure)
end

def fetch3(url)
  ctx = OpenSSL::SSL::Context::Client.new
  # ok: berite.crystal.tls-verify-disabled
  ctx.verify_mode = OpenSSL::SSL::VerifyMode::PEER
  # ok: berite.crystal.tls-verify-disabled
  ctx.ca_certificates = "/etc/app/ca.pem"
  HTTP::Client.get(url, tls: ctx)
end
