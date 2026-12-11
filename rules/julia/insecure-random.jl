using Random

function create_session!(user)
    # ruleid: berite.julia.insecure-random
    user.session_token = randstring(32)
    # ruleid: berite.julia.insecure-random
    reset_code = rand(100000:999999)
    # ok: berite.julia.insecure-random
    user.api_key = randstring(RandomDevice(), 32)
    return user
end

function backoff()
    # ok: berite.julia.insecure-random
    delay = rand(1:500)
    sleep(delay / 1000)
end

function new_nonce()
    # ruleid: berite.julia.insecure-random
    return bytes2hex(rand(UInt8, 16))
end

function sample_rows(df)
    # ok: berite.julia.insecure-random
    return df[randperm(nrow(df))[1:10], :]
end
