using HTTP, MbedTLS

function fetch(url)
    # ruleid: berite.julia.tls-verify-disabled
    HTTP.get(url; require_ssl_verification = false)
end

function fetch2(url)
    # ruleid: berite.julia.tls-verify-disabled
    HTTP.request("GET", url; sslconfig = MbedTLS.SSLConfig(false))
end

# ruleid: berite.julia.tls-verify-disabled
ENV["JULIA_SSL_NO_VERIFY_HOSTS"] = "**"

function fetch3(url)
    # ok: berite.julia.tls-verify-disabled
    HTTP.get(url; require_ssl_verification = true)
end

# ok: berite.julia.tls-verify-disabled
ENV["JULIA_SSL_CA_ROOTS_PATH"] = "/etc/app/ca.pem"
