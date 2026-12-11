import ssl

import aiohttp
import httpx
import jwt
import requests


def call(url, token, key):
    # ruleid: berite.python.tls-verify-disabled
    r = requests.get(url, verify=False)
    # ok: berite.python.tls-verify-disabled
    r2 = requests.get(url, verify="/etc/ssl/private-ca.pem")
    # ruleid: berite.python.tls-verify-disabled
    client = httpx.Client(verify=False)
    # ruleid: berite.python.tls-verify-disabled
    ctx = ssl._create_unverified_context()
    ctx2 = ssl.create_default_context()
    # ruleid: berite.python.tls-verify-disabled
    ctx2.check_hostname = False
    # ruleid: berite.python.tls-verify-disabled
    ctx2.verify_mode = ssl.CERT_NONE
    # ruleid: berite.python.tls-verify-disabled
    conn = aiohttp.TCPConnector(ssl=False)
    # ok: berite.python.tls-verify-disabled
    claims = jwt.decode(token, key, algorithms=["HS256"], verify=False)
    # ok: berite.python.tls-verify-disabled
    ctx3 = ssl.create_default_context(cafile="/etc/ssl/private-ca.pem")
    return r, r2, client, ctx, conn, claims, ctx3
