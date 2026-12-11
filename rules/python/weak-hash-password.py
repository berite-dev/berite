import hashlib


def store(user, password, data):
    # ruleid: berite.python.weak-hash-password
    user.pw = hashlib.md5(password.encode()).hexdigest()
    # ruleid: berite.python.weak-hash-password
    user.pw2 = hashlib.sha1((salt + password).encode()).hexdigest()
    # ruleid: berite.python.weak-hash-password
    h = hashlib.new("md5", user.secret_answer.encode())
    # ok: berite.python.weak-hash-password
    etag = hashlib.md5(data).hexdigest()
    # ok: berite.python.weak-hash-password
    good = hashlib.scrypt(password.encode(), salt=b"x" * 16, n=2**14, r=8, p=1)
    # ok: berite.python.weak-hash-password
    fp = hashlib.md5(password.encode(), usedforsecurity=False)
    return h, etag, good, fp
