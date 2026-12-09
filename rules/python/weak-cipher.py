from Crypto.Cipher import AES, DES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def enc(key, iv, data):
    # ruleid: berite.python.weak-cipher
    a = DES.new(key, DES.MODE_CBC, iv)
    # ruleid: berite.python.weak-cipher
    b = AES.new(key, AES.MODE_ECB)
    # ok: berite.python.weak-cipher
    c = AES.new(key, AES.MODE_GCM)
    # ruleid: berite.python.weak-cipher
    d = Cipher(algorithms.TripleDES(key), modes.CBC(iv))
    # ruleid: berite.python.weak-cipher
    e = Cipher(algorithms.AES(key), modes.ECB())
    # ok: berite.python.weak-cipher
    f = AESGCM(key).encrypt(iv, data, None)
    return a, b, c, d, e, f
