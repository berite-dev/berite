# Test cases for berite.ruby.tls-verify-disabled (opengrep --test). AGPL-3.0, see LICENSE.
class Fetcher
  def get(uri)
    client = Net::HTTP.new(uri.hostname, 8443)
    client.use_ssl = true
    # ruleid: berite.ruby.tls-verify-disabled
    client.verify_mode = OpenSSL::SSL::VERIFY_NONE # lab box
    # ruleid: berite.ruby.tls-verify-disabled
    conn = Faraday.new(url: uri.to_s, ssl: { verify: false })
    # ruleid: berite.ruby.tls-verify-disabled
    RestClient::Request.execute(method: :get, url: uri.to_s, verify_ssl: false)
    # ruleid: berite.ruby.tls-verify-disabled
    Excon.get(uri.to_s, ssl_verify_peer: false)
    # ok: berite.ruby.tls-verify-disabled
    client.verify_mode = OpenSSL::SSL::VERIFY_NONE if Rails.env.development?
    # ok: berite.ruby.tls-verify-disabled
    client.verify_mode = OpenSSL::SSL::VERIFY_PEER # default, kept explicit
    # ok: berite.ruby.tls-verify-disabled
    Faraday.new(url: uri.to_s, ssl: { verify: true, ca_file: "/etc/ssl/private-ca.pem" })
    conn
  end
end
