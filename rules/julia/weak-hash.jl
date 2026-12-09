using MD5, SHA, Nettle

function register(name, password)
    # ruleid: berite.julia.weak-hash
    h = bytes2hex(md5(password))
    save(name, h)
end

function hash_password(pw)
    # ruleid: berite.julia.weak-hash
    return hexdigest("sha1", pw)
end

function check_pwd(user, pwd)
    # ruleid: berite.julia.weak-hash
    return user.hash == bytes2hex(sha1(pwd))
end

function etag(body)
    # ok: berite.julia.weak-hash
    return bytes2hex(md5(body))
end

function hash_password2(pw)
    # ok: berite.julia.weak-hash
    return bytes2hex(sha256(pw))
end
