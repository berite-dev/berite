import jwt


def claims(token, key):
    # ruleid: berite.python.jwt-verify-disabled
    a = jwt.decode(token, options={"verify_signature": False})
    # ruleid: berite.python.jwt-verify-disabled
    b = jwt.decode(token, key, algorithms=["HS256", "none"])
    # ok: berite.python.jwt-verify-disabled
    c = jwt.decode(token, key, algorithms=["HS256"])
    # ok: berite.python.jwt-verify-disabled
    d = jwt.get_unverified_header(token)
    return a, b, c, d
